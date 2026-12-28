//! Harness regressions: realloc writeback parsing
//! against the original serialized layout.

use shc_oracle::sbpf_devnet::{
    HarnessAccount, diff_accounts, parse_input_for_accounts, serialize_input,
};

const PROG: [u8; 32] = [200; 32];

fn accounts() -> Vec<HarnessAccount> {
    vec![
        HarnessAccount::new([1; 32], PROG, 1_000, vec![7u8; 16]),
        HarnessAccount::new([2; 32], PROG, 2_000, vec![9u8; 8]),
    ]
}

// First record: count(8) + header(88) => data_len at 88, data at 96.
const DATA_LEN_OFF: usize = 88;
const DATA_OFF: usize = 96;

#[test]
fn realloc_grow_writeback_parses_against_original_layout() {
    let accts = accounts();
    let mut buf = serialize_input(&PROG, &accts, &[42]).unwrap();
    // Guest grows account 0 from 16 to 100 bytes inside the reserve.
    buf[DATA_LEN_OFF..DATA_LEN_OFF + 8].copy_from_slice(&100u64.to_le_bytes());
    for b in &mut buf[DATA_OFF..DATA_OFF + 100] {
        *b = 0xAB;
    }
    let (parsed, ix, prog) = parse_input_for_accounts(&buf, &accts).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].data, vec![0xABu8; 100]);
    assert_eq!(parsed[1].key, [2; 32]);
    assert_eq!(parsed[1].lamports, 2_000);
    assert_eq!(parsed[1].data, vec![9u8; 8]);
    assert_eq!(ix, vec![42]);
    assert_eq!(prog, PROG);
}

#[test]
fn realloc_shrink_writeback_parses_against_original_layout() {
    let accts = accounts();
    let mut buf = serialize_input(&PROG, &accts, &[42]).unwrap();
    // Guest shrinks account 0 from 16 to 4 bytes; tail bytes remain.
    buf[DATA_LEN_OFF..DATA_LEN_OFF + 8].copy_from_slice(&4u64.to_le_bytes());
    let (parsed, ix, prog) = parse_input_for_accounts(&buf, &accts).unwrap();
    assert_eq!(parsed[0].data, vec![7u8; 4]);
    assert_eq!(parsed[1].key, [2; 32]);
    assert_eq!(parsed[1].data, vec![9u8; 8]);
    assert_eq!(ix, vec![42]);
    assert_eq!(prog, PROG);
}

#[test]
fn realloc_grow_beyond_reserve_rejected() {
    let accts = accounts();
    let mut buf = serialize_input(&PROG, &accts, &[42]).unwrap();
    let too_big = 16 + 10_240 + 1;
    buf[DATA_LEN_OFF..DATA_LEN_OFF + 8].copy_from_slice(&(too_big as u64).to_le_bytes());
    assert!(parse_input_for_accounts(&buf, &accts).is_err());
}

#[test]
fn diff_count_violation_reported_without_diffs() {
    // Empty before, one after: violation must not be dropped.
    let after = vec![HarnessAccount::new([1; 32], PROG, 0, vec![])];
    let parsed = parse_input_for_accounts(&serialize_input(&PROG, &after, &[]).unwrap(), &after)
        .unwrap()
        .0;
    let diffs = diff_accounts(&PROG, &[], &parsed);
    assert!(
        diffs.iter().any(|d| !d.violations.is_empty()),
        "count violation reported: {diffs:?}"
    );
}
