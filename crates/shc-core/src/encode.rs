//! Canonical, versioned binary encoding of [`Transaction`].
//!
//! Layout (all integers big-endian, fields in this exact order):
//!
//! ```text
//! version:          u8, must be 1
//! id:               32 bytes
//! seq:              u64
//! fee_payer:        32 bytes
//! fee:              u64
//! nonce:            u64
//! recent_blockhash: 32 bytes
//! transfers:        u32 count, then per transfer:
//!                     from 32 bytes, to 32 bytes, lamports u64
//! read_accounts:    u32 count, then 32 bytes per account
//! write_accounts:   u32 count, then 32 bytes per account
//! compute_units:    u64
//! ```
//!
//! Decoding is strict: a wrong version byte, any truncated field, any
//! trailing byte after the last field, or a vector count above
//! [`MAX_COUNT`] is an error. Counts are validated before allocation, so
//! a hostile count cannot force a large allocation. Vector order is
//! preserved exactly as encoded; this layer does not sort or deduplicate
//! (that is the metadata module's job).

use crate::types::{AccountId, Transaction, Transfer};

/// The only encoding version this module writes and accepts.
const VERSION: u8 = 1;

/// Maximum accepted length for each vector in a transaction
/// (`transfers`, `read_accounts`, `write_accounts`) when decoding.
const MAX_COUNT: u32 = 10_000;

/// Encodes a transaction in the canonical layout documented above.
///
/// Note: a transaction with a vector longer than the decode limit still
/// encodes (this function cannot fail), but the result will be rejected
/// by [`decode_transaction`]. Callers that need a round-trip must keep
/// each vector at or below 10,000 entries.
pub fn encode_transaction(tx: &Transaction) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        1 + 32
            + 8
            + 32
            + 8
            + 8
            + 32
            + 4
            + tx.transfers.len() * (32 + 32 + 8)
            + 4
            + tx.read_accounts.len() * 32
            + 4
            + tx.write_accounts.len() * 32
            + 8,
    );
    out.push(VERSION);
    out.extend_from_slice(&tx.id);
    out.extend_from_slice(&tx.seq.to_be_bytes());
    out.extend_from_slice(&tx.fee_payer);
    out.extend_from_slice(&tx.fee.to_be_bytes());
    out.extend_from_slice(&tx.nonce.to_be_bytes());
    out.extend_from_slice(&tx.recent_blockhash);

    out.extend_from_slice(&(tx.transfers.len() as u32).to_be_bytes());
    for transfer in &tx.transfers {
        out.extend_from_slice(&transfer.from);
        out.extend_from_slice(&transfer.to);
        out.extend_from_slice(&transfer.lamports.to_be_bytes());
    }

    out.extend_from_slice(&(tx.read_accounts.len() as u32).to_be_bytes());
    for account in &tx.read_accounts {
        out.extend_from_slice(account);
    }

    out.extend_from_slice(&(tx.write_accounts.len() as u32).to_be_bytes());
    for account in &tx.write_accounts {
        out.extend_from_slice(account);
    }

    out.extend_from_slice(&tx.compute_units.to_be_bytes());
    out
}

/// Decodes a transaction, rejecting anything that is not exactly one
/// well-formed version-1 encoding: wrong version, truncated fields,
/// oversize vector counts, and trailing bytes are all errors.
///
/// This is a persistence format for already-authorized
/// internal transactions. It carries no signatures and proves no
/// authorization; never feed untrusted bytes through here into
/// execution. Use the wire sanitize+authorize pipeline instead.
pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, String> {
    let mut reader = Reader { bytes, pos: 0 };

    let version = reader.u8("version")?;
    if version != VERSION {
        return Err(format!(
            "unsupported transaction encoding version {version}, expected {VERSION}"
        ));
    }

    let id = reader.array32("id")?;
    let seq = reader.u64("seq")?;
    let fee_payer = reader.array32("fee_payer")?;
    let fee = reader.u64("fee")?;
    let nonce = reader.u64("nonce")?;
    let recent_blockhash = reader.array32("recent_blockhash")?;

    let transfer_count = reader.count("transfers")?;
    let mut transfers = Vec::with_capacity(transfer_count);
    for _ in 0..transfer_count {
        let from = reader.array32("transfer.from")?;
        let to = reader.array32("transfer.to")?;
        let lamports = reader.u64("transfer.lamports")?;
        transfers.push(Transfer { from, to, lamports });
    }

    let read_accounts = reader.account_list("read_accounts")?;
    let write_accounts = reader.account_list("write_accounts")?;
    let compute_units = reader.u64("compute_units")?;

    if reader.pos != bytes.len() {
        return Err(format!(
            "trailing bytes after transaction: {} extra",
            bytes.len() - reader.pos
        ));
    }

    Ok(Transaction {
        id,
        seq,
        fee_payer,
        fee,
        nonce,
        recent_blockhash,
        transfers,
        read_accounts,
        write_accounts,
        compute_units,
    })
}

/// Explicit trusted-input decode: same as
/// [`decode_transaction`], named so call sites assert provenance.
pub fn decode_trusted_transaction(bytes: &[u8]) -> Result<crate::exec::TrustedTransaction, String> {
    decode_transaction(bytes).map(crate::exec::TrustedTransaction::assume_authorized)
}

/// Cursor over the input that fails on any read past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize, field: &str) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| format!("truncated transaction: {field} overflows input length"))?;
        if end > self.bytes.len() {
            return Err(format!(
                "truncated transaction: {field} needs {n} bytes, {} remain",
                self.bytes.len() - self.pos
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, field: &str) -> Result<u8, String> {
        Ok(self.take(1, field)?[0])
    }

    fn u32(&mut self, field: &str) -> Result<u32, String> {
        let bytes = self.take(4, field)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self, field: &str) -> Result<u64, String> {
        let bytes = self.take(8, field)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn array32(&mut self, field: &str) -> Result<[u8; 32], String> {
        let bytes = self.take(32, field)?;
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    /// Reads a vector count, rejecting oversize counts before any
    /// allocation based on them.
    fn count(&mut self, field: &str) -> Result<usize, String> {
        let count = self.u32(field)?;
        if count > MAX_COUNT {
            return Err(format!(
                "oversize {field} count {count}, maximum is {MAX_COUNT}"
            ));
        }
        Ok(count as usize)
    }

    fn account_list(&mut self, field: &str) -> Result<Vec<AccountId>, String> {
        let count = self.count(field)?;
        // Fail before allocating if the declared entries cannot fit.
        if count
            .checked_mul(32)
            .is_none_or(|needed| needed > self.bytes.len() - self.pos)
        {
            return Err(format!(
                "truncated transaction: {field} declares {count} accounts, {} bytes remain",
                self.bytes.len() - self.pos
            ));
        }
        let mut accounts = Vec::with_capacity(count);
        for _ in 0..count {
            accounts.push(self.array32(field)?);
        }
        Ok(accounts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{account_id, tx_id};

    fn sample_tx() -> Transaction {
        Transaction {
            id: tx_id(11),
            seq: 123,
            fee_payer: account_id(1),
            fee: 5000,
            nonce: 9,
            recent_blockhash: [0xabu8; 32],
            transfers: vec![
                Transfer {
                    from: account_id(1),
                    to: account_id(2),
                    lamports: 1_000_000,
                },
                Transfer {
                    from: account_id(2),
                    to: account_id(3),
                    lamports: u64::MAX,
                },
            ],
            read_accounts: vec![account_id(4), account_id(5)],
            write_accounts: vec![account_id(6)],
            compute_units: 200_000,
        }
    }

    fn empty_tx() -> Transaction {
        Transaction {
            id: tx_id(0),
            seq: 0,
            fee_payer: account_id(0),
            fee: 0,
            nonce: 0,
            recent_blockhash: [0u8; 32],
            transfers: Vec::new(),
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: 0,
        }
    }

    #[test]
    fn round_trip_populated_transaction() {
        let tx = sample_tx();
        let encoded = encode_transaction(&tx);
        assert_eq!(decode_transaction(&encoded).unwrap(), tx);
    }

    #[test]
    fn round_trip_empty_vectors_and_zero_fields() {
        let tx = empty_tx();
        let encoded = encode_transaction(&tx);
        // 1 version + 32 id + 8 seq + 32 payer + 8 fee + 8 nonce
        // + 32 blockhash + 3 * 4 counts + 8 compute units.
        assert_eq!(encoded.len(), 141);
        assert_eq!(decode_transaction(&encoded).unwrap(), tx);
    }

    #[test]
    fn encoding_is_deterministic_and_versioned() {
        let tx = sample_tx();
        let first = encode_transaction(&tx);
        assert_eq!(first, encode_transaction(&tx));
        assert_eq!(first[0], 1, "version byte");
    }

    #[test]
    fn round_trip_preserves_vector_order_and_duplicates() {
        let mut tx = empty_tx();
        tx.read_accounts = vec![account_id(9), account_id(3), account_id(9)];
        tx.write_accounts = vec![account_id(3), account_id(3)];
        let decoded = decode_transaction(&encode_transaction(&tx)).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn decode_rejects_empty_input() {
        assert!(decode_transaction(&[]).is_err());
    }

    #[test]
    fn decode_rejects_wrong_version() {
        let mut encoded = encode_transaction(&sample_tx());
        for bad in [0u8, 2, 255] {
            encoded[0] = bad;
            let err = decode_transaction(&encoded).unwrap_err();
            assert!(err.contains("version"), "unexpected error: {err}");
        }
    }

    #[test]
    fn decode_rejects_every_truncation() {
        let encoded = encode_transaction(&sample_tx());
        for len in 0..encoded.len() {
            assert!(
                decode_transaction(&encoded[..len]).is_err(),
                "prefix of length {len} must not decode"
            );
        }
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut encoded = encode_transaction(&sample_tx());
        encoded.push(0);
        let err = decode_transaction(&encoded).unwrap_err();
        assert!(err.contains("trailing"), "unexpected error: {err}");

        let mut encoded = encode_transaction(&empty_tx());
        encoded.extend_from_slice(&[1, 2, 3]);
        assert!(decode_transaction(&encoded).is_err());
    }

    /// Offsets of the three count fields in an empty-vectors encoding:
    /// header is 121 bytes, then counts at 121, 125, and 129.
    fn empty_encoding_with_count(offset: usize, count: u32) -> Vec<u8> {
        let mut encoded = encode_transaction(&empty_tx());
        encoded[offset..offset + 4].copy_from_slice(&count.to_be_bytes());
        encoded
    }

    #[test]
    fn decode_rejects_oversize_counts() {
        for (offset, field) in [
            (121, "transfers"),
            (125, "read_accounts"),
            (129, "write_accounts"),
        ] {
            for count in [10_001u32, u32::MAX] {
                let encoded = empty_encoding_with_count(offset, count);
                let err = decode_transaction(&encoded).unwrap_err();
                assert!(
                    err.contains("oversize") && err.contains(field),
                    "count {count} at {field}: unexpected error: {err}"
                );
            }
        }
    }

    #[test]
    fn decode_accepts_count_at_limit_but_rejects_truncated_entries() {
        // Exactly at the limit is not oversize; with no entries present
        // it must fail as truncated instead.
        let encoded = empty_encoding_with_count(125, 10_000);
        let err = decode_transaction(&encoded).unwrap_err();
        assert!(err.contains("truncated"), "unexpected error: {err}");
    }

    #[test]
    fn round_trip_at_count_limit() {
        let mut tx = empty_tx();
        tx.read_accounts = (0..10_000u64).map(account_id).collect();
        let decoded = decode_transaction(&encode_transaction(&tx)).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn distinct_transactions_encode_distinctly() {
        let base = sample_tx();
        let mut by_fee = base.clone();
        by_fee.fee += 1;
        let mut by_seq = base.clone();
        by_seq.seq += 1;
        let mut by_transfer = base.clone();
        by_transfer.transfers[0].lamports += 1;
        let encodings = [
            encode_transaction(&base),
            encode_transaction(&by_fee),
            encode_transaction(&by_seq),
            encode_transaction(&by_transfer),
        ];
        for i in 0..encodings.len() {
            for j in i + 1..encodings.len() {
                assert_ne!(encodings[i], encodings[j]);
            }
        }
    }
}
