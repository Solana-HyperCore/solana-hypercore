//! SBPF dynamic-relocation metadata
//! integrity. A relocation *place* must never alias the loader
//! metadata itself (the `PT_DYNAMIC` entries or the `Elf64_Rel`
//! table), by virtual address or by shared file bytes: a loader
//! that applies relocations sequentially in mapped memory would
//! rewrite a later relocation/dynamic entry while this loader
//! validated the original bytes — a loader differential on
//! attacker-controlled ELF. Likewise the "harmless" dynamic tags
//! must mean what they say: `DT_RELCOUNT` must match the relative
//! relocation count, `DT_FLAGS` must not request dynamic behaviour
//! this subset does not implement (text relocations, symbolic /
//! origin lookup, static TLS, unknown bits), and no dynamic tag
//! may appear twice (first-wins vs last-wins loaders would
//! diverge). Model subset only; nothing here claims canonical
//! Solana loader parity.

use shc_core::sbpf::{Program, SbpfError, encode_raw, validate_elf};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;
const ALIAS_VADDR: u64 = 0x1_9000_0000;

const DT_NULL: i64 = 0;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_RELENT: i64 = 19;
const DT_BIND_NOW: i64 = 24;
const DT_FLAGS: i64 = 30;
const DT_RELCOUNT: i64 = 0x6fff_fffa;

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
}
fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// ELF with one text PT_LOAD plus extra phdrs (p_type, flags, vaddr,
/// payload) laid out after the headers, before text. Returns the
/// bytes and each extra payload's file offset.
fn make_elf_extra(text: &[[u8; 8]], extra: &[(u32, u32, u64, Vec<u8>)]) -> (Vec<u8>, Vec<usize>) {
    let phnum = 1 + extra.len();
    let phoff = 64usize;
    let mut off = phoff + phnum * 56;
    let mut offsets = Vec::new();
    for (_, _, _, payload) in extra {
        off = (off + 7) & !7;
        offsets.push(off);
        off += payload.len();
    }
    let text_off = (off + 7) & !7;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put_u16(&mut b, 16, 3); // ET_DYN
    put_u16(&mut b, 18, 247); // EM_BPF
    put_u32(&mut b, 20, 1);
    put_u64(&mut b, 24, TEXT_VADDR);
    put_u64(&mut b, 32, phoff as u64);
    put_u32(&mut b, 48, 3); // sBPF v3
    put_u16(&mut b, 52, 64);
    put_u16(&mut b, 54, 56);
    put_u16(&mut b, 56, phnum as u16);
    for (i, (p_type, flags, vaddr, payload)) in extra.iter().enumerate() {
        let p = phoff + i * 56;
        put_u32(&mut b, p, *p_type);
        put_u32(&mut b, p + 4, *flags);
        put_u64(&mut b, p + 8, offsets[i] as u64);
        put_u64(&mut b, p + 16, *vaddr);
        put_u64(&mut b, p + 32, payload.len() as u64);
        put_u64(&mut b, p + 40, payload.len() as u64);
        put_u64(&mut b, p + 48, 8);
        b[offsets[i]..offsets[i] + payload.len()].copy_from_slice(payload);
    }
    let p = phoff + extra.len() * 56;
    put_u32(&mut b, p, 1);
    put_u32(&mut b, p + 4, 5); // PF_R|PF_X
    put_u64(&mut b, p + 8, text_off as u64);
    put_u64(&mut b, p + 16, TEXT_VADDR);
    put_u64(&mut b, p + 32, text_len as u64);
    put_u64(&mut b, p + 40, text_len as u64);
    put_u64(&mut b, p + 48, 8);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    (b, offsets)
}

fn dyn_bytes(entries: &[(i64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, val) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Data segment (256 bytes): relocated pointer at +0 (target
/// DATA+16), one Elf64_Rel at +32 (place DATA, R_BPF_64_RELATIVE),
/// and a copy of `entries` at +64 for the congruent-dynamic form.
fn base_data(entries: &[(i64, u64)]) -> Vec<u8> {
    let mut data = vec![0u8; 256];
    put_u64(&mut data, 0, DATA_VADDR + 16);
    put_u64(&mut data, 32, DATA_VADDR); // r_offset
    put_u64(&mut data, 40, 8); // r_info: sym 0, R_BPF_64_RELATIVE
    let dyn_copy = dyn_bytes(entries);
    data[64..64 + dyn_copy.len()].copy_from_slice(&dyn_copy);
    data
}

/// Legacy form: PT_DYNAMIC payload separate, p_vaddr = 0.
fn elf_with_dynamic(data: Vec<u8>, entries: &[(i64, u64)]) -> Vec<u8> {
    make_elf_extra(
        &[exit()],
        &[(1, 6, DATA_VADDR, data), (2, 4, 0, dyn_bytes(entries))],
    )
    .0
}

fn rel_entries(extra: &[(i64, u64)]) -> Vec<(i64, u64)> {
    let mut entries = vec![(DT_REL, DATA_VADDR + 32), (DT_RELSZ, 16), (DT_RELENT, 16)];
    entries.extend_from_slice(extra);
    entries.push((DT_NULL, 0));
    entries
}

#[test]
fn valid_relcount_flags_and_bind_now_accepted() {
    // The shape a real sBPF linker emits: RELCOUNT matching the
    // one relative relocation, DT_FLAGS carrying only DF_BIND_NOW
    // (0x8), and a DT_BIND_NOW entry. Must keep loading, with the
    // relocation validated and applied.
    let entries = rel_entries(&[(DT_RELCOUNT, 1), (DT_FLAGS, 0x8), (DT_BIND_NOW, 0)]);
    let elf = elf_with_dynamic(base_data(&entries), &entries);
    let info = validate_elf(&elf).unwrap();
    assert_eq!(info.relocations.len(), 1);
    assert_eq!(info.relocations[0].offset, DATA_VADDR);
    assert_eq!(info.relocations[0].value, DATA_VADDR + 16);
    assert!(Program::from_elf(&elf).is_ok());

    // DT_FLAGS = 0 is likewise harmless.
    let entries = rel_entries(&[(DT_FLAGS, 0)]);
    let elf = elf_with_dynamic(base_data(&entries), &entries);
    assert!(validate_elf(&elf).is_ok());

    // No relocation table at all with RELCOUNT = 0: consistent.
    let entries = [(DT_RELCOUNT, 0), (DT_NULL, 0)];
    let elf = elf_with_dynamic(base_data(&entries), &entries);
    let info = validate_elf(&elf).unwrap();
    assert!(info.relocations.is_empty());
}

#[test]
fn relcount_mismatch_rejected() {
    // RELCOUNT is the number of R_BPF_64_RELATIVE entries; every
    // relocation this subset accepts is relative, so it must equal
    // the table count exactly. A smaller count tells another
    // loader to apply only a prefix; a larger count is a lie
    // about the table. Both are explicit load errors.
    for count in [0u64, 2, u64::MAX] {
        let entries = rel_entries(&[(DT_RELCOUNT, count)]);
        let elf = elf_with_dynamic(base_data(&entries), &entries);
        assert!(
            matches!(validate_elf(&elf), Err(SbpfError::MalformedDynamic(_))),
            "RELCOUNT={count} with one relocation must be rejected"
        );
    }
    // RELCOUNT claiming relocations with no DT_REL table at all.
    let entries = [(DT_RELCOUNT, 1), (DT_NULL, 0)];
    let elf = elf_with_dynamic(base_data(&entries), &entries);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
}

#[test]
fn dt_flags_unsupported_bits_and_duplicate_tags_rejected() {
    // DF_ORIGIN (0x1), DF_SYMBOLIC (0x2), DF_TEXTREL (0x4),
    // DF_STATIC_TLS (0x10), and unknown bits each request dynamic
    // behaviour this subset does not implement; silently ignoring
    // them would diverge from a loader that honours them.
    for flags in [0x1u64, 0x2, 0x4, 0x10, 0x8000, 0x8 | 0x4] {
        let entries = rel_entries(&[(DT_FLAGS, flags)]);
        let elf = elf_with_dynamic(base_data(&entries), &entries);
        assert!(
            matches!(validate_elf(&elf), Err(SbpfError::MalformedDynamic(_))),
            "DT_FLAGS={flags:#x} must be rejected"
        );
    }
    // Duplicate "harmless" tags: first-wins and last-wins loaders
    // would read different values, so duplicates are malformed
    // even when each value is individually acceptable.
    for extra in [
        vec![(DT_FLAGS, 0), (DT_FLAGS, 0)],
        vec![(DT_BIND_NOW, 0), (DT_BIND_NOW, 0)],
        vec![(DT_RELCOUNT, 1), (DT_RELCOUNT, 1)],
    ] {
        let entries = rel_entries(&extra);
        let elf = elf_with_dynamic(base_data(&entries), &entries);
        assert!(
            matches!(validate_elf(&elf), Err(SbpfError::MalformedDynamic(_))),
            "duplicate tag in {extra:?} must be rejected"
        );
    }
}

#[test]
fn relocation_place_overlapping_rel_table_rejected() {
    // Two relocations; the first one's place is the second
    // entry's r_offset field. Applying relocations sequentially
    // in mapped memory would rewrite the second entry after it
    // was validated here. The stored value at the place is the
    // second entry's r_offset (DATA+16), a valid target, so only
    // the metadata-aliasing check can reject this.
    let mut data = vec![0u8; 128];
    put_u64(&mut data, 16, DATA_VADDR + 16); // target stored at second place
    put_u64(&mut data, 32, DATA_VADDR + 48); // entry 0: place = entry 1 r_offset
    put_u64(&mut data, 40, 8);
    put_u64(&mut data, 48, DATA_VADDR + 16); // entry 1: r_offset (also entry 0's stored value)
    put_u64(&mut data, 56, 8);
    let entries = [
        (DT_REL, DATA_VADDR + 32),
        (DT_RELSZ, 32),
        (DT_RELENT, 16),
        (DT_RELCOUNT, 2),
        (DT_NULL, 0),
    ];
    let elf = elf_with_dynamic(data, &entries);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
    assert!(Program::from_elf(&elf).is_err());
}

#[test]
fn relocation_place_overlapping_dynamic_entries_rejected() {
    // Congruent PT_DYNAMIC inside the data segment at +64; the
    // relocation place is the DT_REL entry's value field (+72),
    // whose stored value (the rel-table address) is a valid
    // target. Applying it would rewrite the dynamic metadata a
    // sequential loader already consumed — or, read in the other
    // order, change where that loader finds the rel table.
    let entries = rel_entries(&[(DT_RELCOUNT, 1)]);
    let mut data = base_data(&entries);
    // Rel entry at +32: place = DT_REL value field at +72.
    put_u64(&mut data, 32, DATA_VADDR + 72);
    let (mut elf, offsets) = make_elf_extra(
        &[exit()],
        &[(1, 6, DATA_VADDR, data), (2, 4, 0, dyn_bytes(&entries))],
    );
    // Patch PT_DYNAMIC (second phdr) to name the in-segment copy
    // congruently by file offset and vaddr.
    let dyn_phdr = 64 + 56;
    put_u64(&mut elf, dyn_phdr + 8, (offsets[0] + 64) as u64);
    put_u64(&mut elf, dyn_phdr + 16, DATA_VADDR + 64);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
}

#[test]
fn relocation_place_file_alias_of_dynamic_rejected() {
    // Same aliasing through shared file bytes: a second PT_LOAD
    // maps the data segment's exact file range at a different
    // vaddr, and the relocation place names the DT_REL value
    // field through that alias. Virtual ranges do not overlap
    // the dynamic entries; the file ranges do. A loader mapping
    // the file once would see the dynamic entry rewritten.
    let entries = rel_entries(&[(DT_RELCOUNT, 1)]);
    let mut data = base_data(&entries);
    // Rel entry at +32: place = alias of the DT_REL value field.
    put_u64(&mut data, 32, ALIAS_VADDR + 72);
    let (mut elf, offsets) = make_elf_extra(
        &[exit()],
        &[
            (1, 6, DATA_VADDR, data),
            (1, 6, ALIAS_VADDR, vec![0u8; 256]),
            (2, 4, 0, dyn_bytes(&entries)),
        ],
    );
    // Alias segment (second phdr) maps the data segment's bytes.
    let alias_phdr = 64 + 56;
    put_u64(&mut elf, alias_phdr + 8, offsets[0] as u64);
    // PT_DYNAMIC (third phdr) names the in-segment copy.
    let dyn_phdr = 64 + 2 * 56;
    put_u64(&mut elf, dyn_phdr + 8, (offsets[0] + 64) as u64);
    put_u64(&mut elf, dyn_phdr + 16, DATA_VADDR + 64);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
}

#[test]
fn relocation_place_adjacent_to_metadata_accepted() {
    // Boundary: place immediately after the rel table (+48) and
    // immediately before the dynamic copy (+56..+64 is the last
    // slot before it; here +48) must not false-positive.
    let entries = rel_entries(&[(DT_RELCOUNT, 1)]);
    let mut data = base_data(&entries);
    put_u64(&mut data, 32, DATA_VADDR + 48); // place right after rel table
    put_u64(&mut data, 48, DATA_VADDR + 16); // stored target
    let elf = elf_with_dynamic(data, &entries);
    let info = validate_elf(&elf).unwrap();
    assert_eq!(info.relocations.len(), 1);
    assert_eq!(info.relocations[0].offset, DATA_VADDR + 48);
}
