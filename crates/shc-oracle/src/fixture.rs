//! Text fixture bundles (format v1) for differential oracle checks.
//!
//! The format is documented in `docs/ARCHITECTURE.md`. It is deliberately small:
//! initial accounts, simplified transfer transactions in canonical sequence
//! order, the expected success flag and fee for each transaction, and an
//! optional expected final state root. Parsing is strict and canonical so a
//! bundle means exactly one thing; serialization emits the canonical form.

use shc_core::state::{AccountState, State};
use shc_core::types::{AccountId, Transaction, Transfer};

/// Maximum number of lines accepted in one bundle.
const MAX_LINES: usize = 100_000;
/// Maximum length of one line, in bytes.
const MAX_LINE_BYTES: usize = 1_024;
/// Maximum number of initial accounts in one bundle.
const MAX_ACCOUNTS: usize = 10_000;
/// Maximum number of transactions in one bundle.
const MAX_TRANSACTIONS: usize = 10_000;
/// Maximum number of transfers in one transaction.
const MAX_TRANSFERS_PER_TX: usize = 1_000;
/// Maximum number of read (or write) accounts declared on one transaction.
const MAX_ACCESS_PER_TX: usize = 1_000;

/// One initial account in a fixture bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureAccount {
    pub id: AccountId,
    pub lamports: u64,
    pub nonce: u64,
}

/// A parsed fixture bundle.
///
/// `expected_success[i]` and `expected_fees[i]` describe
/// `transactions[i]`. Transactions are stored in strictly increasing `seq`
/// order (enforced by [`parse_bundle`]), which is also the canonical
/// execution order, so expectations line up index-for-index with the
/// outcomes returned by the engine. `expected_root_hex` is `None` when the
/// bundle does not pin a final state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureBundle {
    pub name: String,
    pub accounts: Vec<FixtureAccount>,
    pub transactions: Vec<Transaction>,
    pub expected_success: Vec<bool>,
    pub expected_fees: Vec<u64>,
    pub expected_root_hex: Option<String>,
}

fn err(line: usize, message: impl std::fmt::Display) -> String {
    format!("line {line}: {message}")
}

/// Decode a canonical 64-character lowercase hex identifier.
fn parse_hex32(token: &str, line: usize, what: &str) -> Result<[u8; 32], String> {
    if token.len() != 64 {
        return Err(err(
            line,
            format!(
                "{what} must be exactly 64 lowercase hex characters, got {} characters",
                token.len()
            ),
        ));
    }
    let bytes = token.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_value(bytes[2 * i]).ok_or_else(|| {
            err(
                line,
                format!("{what} must be lowercase hex (0-9, a-f), got '{token}'"),
            )
        })?;
        let lo = hex_value(bytes[2 * i + 1]).ok_or_else(|| {
            err(
                line,
                format!("{what} must be lowercase hex (0-9, a-f), got '{token}'"),
            )
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn to_hex32(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a canonical unsigned decimal: digits only, no sign, and no leading
/// zero unless the value is exactly `0`.
fn parse_u64(token: &str, line: usize, what: &str) -> Result<u64, String> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err(
            line,
            format!("{what} must be an unsigned decimal integer, got '{token}'"),
        ));
    }
    if token.len() > 1 && token.starts_with('0') {
        return Err(err(
            line,
            format!("{what} must not have leading zeros, got '{token}'"),
        ));
    }
    token
        .parse::<u64>()
        .map_err(|_| err(line, format!("{what} is out of range for u64: '{token}'")))
}

fn parse_bool(token: &str, line: usize) -> Result<bool, String> {
    match token {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(err(
            line,
            format!("expected success must be 'true' or 'false', got '{token}'"),
        )),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn expect_arity(tokens: &[&str], arity: usize, line: usize, directive: &str) -> Result<(), String> {
    if tokens.len() != arity {
        return Err(err(
            line,
            format!(
                "'{directive}' takes {} argument(s), got {}",
                arity - 1,
                tokens.len() - 1
            ),
        ));
    }
    Ok(())
}

/// Parse a fixture bundle in format v1 (see `docs/ARCHITECTURE.md`).
///
/// Strict: the header and name come first, accounts come before
/// transactions, `transfer`/`read`/`write` lines belong to the most recent
/// `tx`, `expect` lines follow all transactions in index order, the optional
/// `root` line follows the expectations, and `end` is the last meaningful
/// line. Blank lines and full-line `#` comments are ignored. Every error
/// names the 1-based line number that caused it.
///
/// Semantic problems that a fixture may exist to exercise — duplicate
/// transaction ids, nonce mismatches, unknown fee payers, insufficient
/// funds — are *not* parse errors. Duplicate account ids and non-increasing
/// transaction sequence numbers are.
pub fn parse_bundle(text: &str) -> Result<FixtureBundle, String> {
    let mut name: Option<String> = None;
    let mut accounts: Vec<FixtureAccount> = Vec::new();
    let mut transactions: Vec<Transaction> = Vec::new();
    let mut expected_success: Vec<bool> = Vec::new();
    let mut expected_fees: Vec<u64> = Vec::new();
    let mut expected_root_hex: Option<String> = None;

    let mut seen_header = false;
    let mut seen_tx = false;
    let mut seen_expect = false;
    let mut seen_root = false;
    let mut seen_end = false;
    let mut last_line = 0usize;

    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        last_line = line;
        if line > MAX_LINES {
            return Err(err(line, format!("bundle exceeds {MAX_LINES} lines")));
        }
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(err(line, format!("line exceeds {MAX_LINE_BYTES} bytes")));
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if seen_end {
            return Err(err(line, "unexpected content after 'end'"));
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let directive = tokens[0];

        if !seen_header {
            if tokens != ["hypercore-bundle", "1"] {
                return Err(err(line, "first line must be exactly 'hypercore-bundle 1'"));
            }
            seen_header = true;
            continue;
        }
        if name.is_none() {
            if directive != "name" {
                return Err(err(line, "second line must be 'name <bundle-name>'"));
            }
            expect_arity(&tokens, 2, line, directive)?;
            if !valid_name(tokens[1]) {
                return Err(err(
                    line,
                    format!(
                        "bundle name must be 1-128 characters of [A-Za-z0-9_-], got '{}'",
                        tokens[1]
                    ),
                ));
            }
            name = Some(tokens[1].to_string());
            continue;
        }

        match directive {
            "hypercore-bundle" | "name" => {
                return Err(err(line, format!("duplicate '{directive}' line")));
            }
            "account" => {
                if seen_tx || seen_expect || seen_root {
                    return Err(err(line, "'account' lines must come before any 'tx' line"));
                }
                expect_arity(&tokens, 4, line, directive)?;
                if accounts.len() >= MAX_ACCOUNTS {
                    return Err(err(line, format!("bundle exceeds {MAX_ACCOUNTS} accounts")));
                }
                let id = parse_hex32(tokens[1], line, "account id")?;
                if accounts.iter().any(|a| a.id == id) {
                    return Err(err(line, format!("duplicate account id '{}'", tokens[1])));
                }
                let lamports = parse_u64(tokens[2], line, "account lamports")?;
                let nonce = parse_u64(tokens[3], line, "account nonce")?;
                accounts.push(FixtureAccount {
                    id,
                    lamports,
                    nonce,
                });
            }
            "tx" => {
                if seen_expect || seen_root {
                    return Err(err(
                        line,
                        "'tx' lines must come before any 'expect' or 'root' line",
                    ));
                }
                expect_arity(&tokens, 8, line, directive)?;
                if transactions.len() >= MAX_TRANSACTIONS {
                    return Err(err(
                        line,
                        format!("bundle exceeds {MAX_TRANSACTIONS} transactions"),
                    ));
                }
                let seq = parse_u64(tokens[1], line, "tx seq")?;
                if let Some(prev) = transactions.last()
                    && seq <= prev.seq
                {
                    return Err(err(
                        line,
                        format!(
                            "tx seq must strictly increase (previous seq {}, got {seq})",
                            prev.seq
                        ),
                    ));
                }
                let id = parse_hex32(tokens[2], line, "tx id")?;
                let fee_payer = parse_hex32(tokens[3], line, "fee payer")?;
                let fee = parse_u64(tokens[4], line, "tx fee")?;
                let nonce = parse_u64(tokens[5], line, "tx nonce")?;
                let recent_blockhash = parse_hex32(tokens[6], line, "recent blockhash")?;
                let compute_units = parse_u64(tokens[7], line, "tx compute units")?;
                transactions.push(Transaction {
                    id,
                    seq,
                    fee_payer,
                    fee,
                    nonce,
                    recent_blockhash,
                    transfers: Vec::new(),
                    read_accounts: Vec::new(),
                    write_accounts: Vec::new(),
                    compute_units,
                });
                seen_tx = true;
            }
            "transfer" | "read" | "write" => {
                if seen_expect || seen_root {
                    return Err(err(
                        line,
                        format!("'{directive}' lines must come before any 'expect' or 'root' line"),
                    ));
                }
                let Some(tx) = transactions.last_mut() else {
                    return Err(err(
                        line,
                        format!("'{directive}' line has no preceding 'tx' line"),
                    ));
                };
                match directive {
                    "transfer" => {
                        expect_arity(&tokens, 4, line, directive)?;
                        if tx.transfers.len() >= MAX_TRANSFERS_PER_TX {
                            return Err(err(
                                line,
                                format!("transaction exceeds {MAX_TRANSFERS_PER_TX} transfers"),
                            ));
                        }
                        let from = parse_hex32(tokens[1], line, "transfer from")?;
                        let to = parse_hex32(tokens[2], line, "transfer to")?;
                        let lamports = parse_u64(tokens[3], line, "transfer lamports")?;
                        tx.transfers.push(Transfer { from, to, lamports });
                    }
                    "read" => {
                        expect_arity(&tokens, 2, line, directive)?;
                        if tx.read_accounts.len() >= MAX_ACCESS_PER_TX {
                            return Err(err(
                                line,
                                format!("transaction exceeds {MAX_ACCESS_PER_TX} read accounts"),
                            ));
                        }
                        let id = parse_hex32(tokens[1], line, "read account")?;
                        if tx.read_accounts.contains(&id) {
                            return Err(err(
                                line,
                                format!("duplicate read account '{}'", tokens[1]),
                            ));
                        }
                        tx.read_accounts.push(id);
                    }
                    _ => {
                        expect_arity(&tokens, 2, line, directive)?;
                        if tx.write_accounts.len() >= MAX_ACCESS_PER_TX {
                            return Err(err(
                                line,
                                format!("transaction exceeds {MAX_ACCESS_PER_TX} write accounts"),
                            ));
                        }
                        let id = parse_hex32(tokens[1], line, "write account")?;
                        if tx.write_accounts.contains(&id) {
                            return Err(err(
                                line,
                                format!("duplicate write account '{}'", tokens[1]),
                            ));
                        }
                        tx.write_accounts.push(id);
                    }
                }
            }
            "expect" => {
                if seen_root {
                    return Err(err(line, "'expect' lines must come before 'root'"));
                }
                expect_arity(&tokens, 4, line, directive)?;
                let index = parse_u64(tokens[1], line, "expect index")?;
                let expected_index = expected_success.len() as u64;
                if index != expected_index {
                    return Err(err(
                        line,
                        format!("expect index must be {expected_index} (in order), got {index}"),
                    ));
                }
                if expected_success.len() >= transactions.len() {
                    return Err(err(
                        line,
                        format!(
                            "more 'expect' lines than transactions ({})",
                            transactions.len()
                        ),
                    ));
                }
                expected_success.push(parse_bool(tokens[2], line)?);
                expected_fees.push(parse_u64(tokens[3], line, "expected fee")?);
                seen_expect = true;
            }
            "root" => {
                expect_arity(&tokens, 2, line, directive)?;
                if seen_root {
                    return Err(err(line, "duplicate 'root' line"));
                }
                if expected_success.len() != transactions.len() {
                    return Err(err(
                        line,
                        format!(
                            "'root' before all expectations: {} of {} 'expect' lines given",
                            expected_success.len(),
                            transactions.len()
                        ),
                    ));
                }
                // Validate canonical form; store the token as written.
                parse_hex32(tokens[1], line, "expected root")?;
                expected_root_hex = Some(tokens[1].to_string());
                seen_root = true;
            }
            "end" => {
                expect_arity(&tokens, 1, line, directive)?;
                if expected_success.len() != transactions.len() {
                    return Err(err(
                        line,
                        format!(
                            "missing expectations: {} of {} 'expect' lines given",
                            expected_success.len(),
                            transactions.len()
                        ),
                    ));
                }
                seen_end = true;
            }
            _ => {
                return Err(err(line, format!("unknown directive '{directive}'")));
            }
        }
    }

    let eof_line = last_line + 1;
    if !seen_header {
        return Err(err(eof_line, "empty bundle: missing 'hypercore-bundle 1'"));
    }
    let Some(name) = name else {
        return Err(err(
            eof_line,
            "unexpected end of bundle: missing 'name' line",
        ));
    };
    if !seen_end {
        return Err(err(
            eof_line,
            "unexpected end of bundle: missing 'end' line",
        ));
    }

    Ok(FixtureBundle {
        name,
        accounts,
        transactions,
        expected_success,
        expected_fees,
        expected_root_hex,
    })
}

/// Serialize a bundle in canonical format v1.
///
/// For any bundle produced by [`parse_bundle`],
/// `parse_bundle(&serialize_bundle(&bundle))` yields the same bundle, and
/// serializing that result again yields the identical text. Bundles built
/// by hand must satisfy the format invariants (valid name, strictly
/// increasing `seq`, one expectation per transaction, lowercase-hex root if
/// present) for the output to parse back; expectations beyond the shorter
/// of `expected_success`/`expected_fees` are filled with `false`/`0` so
/// the output always has one `expect` line per transaction.
pub fn serialize_bundle(bundle: &FixtureBundle) -> String {
    let mut out = String::new();
    out.push_str("hypercore-bundle 1\n");
    out.push_str(&format!("name {}\n", bundle.name));
    for account in &bundle.accounts {
        out.push_str(&format!(
            "account {} {} {}\n",
            to_hex32(&account.id),
            account.lamports,
            account.nonce
        ));
    }
    for tx in &bundle.transactions {
        out.push_str(&format!(
            "tx {} {} {} {} {} {} {}\n",
            tx.seq,
            to_hex32(&tx.id),
            to_hex32(&tx.fee_payer),
            tx.fee,
            tx.nonce,
            to_hex32(&tx.recent_blockhash),
            tx.compute_units
        ));
        for transfer in &tx.transfers {
            out.push_str(&format!(
                "transfer {} {} {}\n",
                to_hex32(&transfer.from),
                to_hex32(&transfer.to),
                transfer.lamports
            ));
        }
        for id in &tx.read_accounts {
            out.push_str(&format!("read {}\n", to_hex32(id)));
        }
        for id in &tx.write_accounts {
            out.push_str(&format!("write {}\n", to_hex32(id)));
        }
    }
    for index in 0..bundle.transactions.len() {
        let success = bundle.expected_success.get(index).copied().unwrap_or(false);
        let fee = bundle.expected_fees.get(index).copied().unwrap_or(0);
        out.push_str(&format!("expect {index} {success} {fee}\n"));
    }
    if let Some(root) = &bundle.expected_root_hex {
        out.push_str(&format!("root {root}\n"));
    }
    out.push_str("end\n");
    out
}

/// Build the initial state for a bundle.
///
/// Each fixture account becomes an account owned by the system owner
/// (`[0u8; 32]`) with empty data and version 0, so its first committed
/// write bumps it to version 1.
pub fn bundle_state(bundle: &FixtureBundle) -> State {
    let mut state = State::new();
    for account in &bundle.accounts {
        state.insert(
            account.id,
            AccountState {
                lamports: account.lamports,
                owner: [0u8; 32],
                data: Vec::new(),
                nonce: account.nonce,
                version: 0,
            },
        );
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const TX0: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH: &str = "9999999999999999999999999999999999999999999999999999999999999999";

    fn sample_text() -> String {
        format!(
            "# a comment\n\
             hypercore-bundle 1\n\
             name sample\n\
             account {A} 1000000 0\n\
             account {B} 100000 3\n\
             tx 0 {TX0} {A} 5000 0 {HASH} 200\n\
             transfer {A} {B} 10000\n\
             read {B}\n\
             write {A}\n\
             expect 0 true 5000\n\
             end\n"
        )
    }

    #[test]
    fn round_trip_parse_serialize_parse() {
        let bundle = parse_bundle(&sample_text()).expect("sample parses");
        assert_eq!(bundle.name, "sample");
        assert_eq!(bundle.accounts.len(), 2);
        assert_eq!(bundle.transactions.len(), 1);
        assert_eq!(bundle.expected_success, vec![true]);
        assert_eq!(bundle.expected_fees, vec![5000]);
        assert_eq!(bundle.expected_root_hex, None);

        let text = serialize_bundle(&bundle);
        let reparsed = parse_bundle(&text).expect("serialized form parses");
        assert_eq!(bundle, reparsed);
        // Canonical form is a fixed point.
        assert_eq!(serialize_bundle(&reparsed), text);
        // Comments are not preserved; everything else is canonical.
        assert!(!text.contains('#'));
    }

    #[test]
    fn round_trip_with_root_and_no_transactions() {
        let text = format!("hypercore-bundle 1\nname empty\naccount {A} 7 2\nroot {HASH}\nend\n");
        let bundle = parse_bundle(&text).expect("parses");
        assert_eq!(bundle.expected_root_hex.as_deref(), Some(HASH));
        assert_eq!(serialize_bundle(&bundle), text);
    }

    #[test]
    fn bundle_state_uses_system_owner_empty_data_version_zero() {
        let bundle = parse_bundle(&sample_text()).expect("sample parses");
        let state = bundle_state(&bundle);
        assert_eq!(state.len(), 2);
        let a = state
            .get(&bundle.accounts[0].id)
            .expect("account A present");
        assert_eq!(a.lamports, 1_000_000);
        assert_eq!(a.nonce, 0);
        assert_eq!(a.owner, [0u8; 32]);
        assert!(a.data.is_empty());
        assert_eq!(a.version, 0);
        assert_eq!(state.total_lamports(), 1_100_000);
    }

    #[test]
    fn parse_errors_name_the_line() {
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "line 1:"),
            ("hypercore-bundle 2\nname x\nend\n".into(), "line 1:"),
            ("name x\nend\n".into(), "line 1:"),
            ("hypercore-bundle 1\nend\n".into(), "line 2:"),
            ("hypercore-bundle 1\nname bad name\nend\n".into(), "line 2:"),
            (
                "hypercore-bundle 1\nname x\nbogus 1\nend\n".into(),
                "line 3:",
            ),
            (
                format!("hypercore-bundle 1\nname x\naccount {A} 1 0\naccount {A} 2 0\nend\n"),
                "line 4:",
            ),
            (
                // Uppercase hex is not canonical.
                format!(
                    "hypercore-bundle 1\nname x\naccount {} 1 0\nend\n",
                    "A".repeat(64)
                ),
                "line 3:",
            ),
            (
                format!("hypercore-bundle 1\nname x\naccount {A} 01 0\nend\n"),
                "line 3:",
            ),
            (
                format!("hypercore-bundle 1\nname x\naccount {A} -1 0\nend\n"),
                "line 3:",
            ),
            (
                format!("hypercore-bundle 1\nname x\ntransfer {A} {B} 1\nend\n"),
                "line 3:",
            ),
            (
                // seq must strictly increase.
                format!(
                    "hypercore-bundle 1\nname x\naccount {A} 100 0\n\
                     tx 5 {TX0} {A} 1 0 {HASH} 1\n\
                     tx 5 {TX0} {A} 1 1 {HASH} 1\n\
                     expect 0 true 1\nexpect 1 true 1\nend\n"
                ),
                "line 5:",
            ),
            (
                // Account after tx.
                format!(
                    "hypercore-bundle 1\nname x\ntx 0 {TX0} {A} 1 0 {HASH} 1\n\
                     account {A} 100 0\nexpect 0 true 1\nend\n"
                ),
                "line 4:",
            ),
            (
                // Expect index out of order.
                format!(
                    "hypercore-bundle 1\nname x\ntx 0 {TX0} {A} 1 0 {HASH} 1\n\
                     expect 1 true 1\nend\n"
                ),
                "line 4:",
            ),
            (
                // Bad boolean.
                format!(
                    "hypercore-bundle 1\nname x\ntx 0 {TX0} {A} 1 0 {HASH} 1\n\
                     expect 0 yes 1\nend\n"
                ),
                "line 4:",
            ),
            (
                // Missing expectation at end.
                format!("hypercore-bundle 1\nname x\ntx 0 {TX0} {A} 1 0 {HASH} 1\nend\n"),
                "line 4:",
            ),
            (
                // Root before expectations.
                format!(
                    "hypercore-bundle 1\nname x\ntx 0 {TX0} {A} 1 0 {HASH} 1\n\
                     root {HASH}\nexpect 0 true 1\nend\n"
                ),
                "line 4:",
            ),
            (
                "hypercore-bundle 1\nname x\nend\naccount x\n".into(),
                "line 4:",
            ),
            (
                // Missing end: error points one past the last line.
                "hypercore-bundle 1\nname x\n".into(),
                "line 3:",
            ),
            (
                // Wrong arity.
                format!("hypercore-bundle 1\nname x\naccount {A} 1\nend\n"),
                "line 3:",
            ),
        ];
        for (text, prefix) in cases {
            let error = parse_bundle(&text).expect_err("must not parse");
            assert!(
                error.starts_with(prefix),
                "expected error starting with {prefix:?}, got {error:?} for input {text:?}"
            );
        }
    }

    #[test]
    fn shipped_bundles_parse_and_round_trip() {
        let shipped = [
            include_str!("../../../fixtures/independent-transfers.bundle"),
            include_str!("../../../fixtures/hot-account-conflict-failure.bundle"),
            include_str!("../../../fixtures/duplicate-and-nonce-failure.bundle"),
        ];
        for text in shipped {
            let bundle = parse_bundle(text).expect("shipped bundle parses");
            assert_eq!(bundle.expected_success.len(), bundle.transactions.len());
            assert_eq!(bundle.expected_fees.len(), bundle.transactions.len());
            // A root line may or may not be pinned yet (see docs/ARCHITECTURE.md);
            // either way the bundle must round-trip.
            let reparsed = parse_bundle(&serialize_bundle(&bundle)).expect("round-trips");
            assert_eq!(bundle, reparsed);
        }
    }
}
