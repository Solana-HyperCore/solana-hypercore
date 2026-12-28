//! Deshredding entry decoding + block reconstruction accounting
//! (standalone subset; no peer, no keys, no funds, no mainnet).
//!
//! In simple words: deshredding joins data shreds back into ledger
//! bytes. Those bytes are supposed to be a batch of Proof-of-History
//! entries. A tick entry carries no transactions and only advances
//! the hash chain; a transaction entry carries transactions whose
//! signatures are mixed into the chain. This module decodes that
//! batch shape, classifies tick vs transaction entries, can verify
//! the PoH hash chain with a caller-supplied SHA-256 function, and
//! accounts for a whole block assembled from data-complete
//! components (entries / transactions / ticks / shred gaps).
//!
//! # Grammar subset, exactly
//!
//! ```text
//! batch       := entry_count:u64le entry*
//! entry       := num_hashes:u64le hash:[u8;32] tx_count:u64le tx*
//! tx          := legacy-or-v0 wire transaction, self-delimiting:
//!                shortvec(sig_count) sig[64]* message
//! message     := [0x80] header[3] shortvec(key_count) key[32]*
//!                blockhash[32] shortvec(ix_count) ix*
//!                (v0 only: shortvec(lookup_count) lookup*)
//! ix          := program_index:u8 shortvec(n) index[n]
//!                shortvec(m) data[m]
//! lookup      := key[32] shortvec(n) index[n] shortvec(m) index[m]
//! shortvec    := canonical compact-u16 (1-3 bytes, shortest form)
//! ```
//!
//! Field order and meaning (`num_hashes`, `hash`, `transactions`;
//! tick iff transactions is empty), the PoH `next_hash` rule
//! (hash `num_hashes - 1` times, then one tick hash or one
//! record/mixin hash; `num_hashes == 0` with no transactions is the
//! identity), `hash_transactions` (Merkle root over all transaction
//! signatures, empty = zero hash), the Merkle leaf/node prefixes
//! (`0x00` / `0x01`, odd node duplicated), and the PoH record rule
//! (`sha256(prev_hash || mixin)`) are pinned from published Agave
//! crate source text checked 2026-12-16: `solana-entry` 3.0.8
//! `entry.rs` / `poh.rs` and `solana-merkle-tree` 1.9.7
//! `merkle_tree.rs` on docs.rs. No reference client was run and no
//! real block bytes were captured.
//!
//! # What this is not (must-prove, exact blockers)
//!
//! See [`ENTRY_DECODE_MUST_PROVE`]. In particular the transaction
//! encoding inside a serialized entry batch is serializer- and
//! release-dependent: older bincode serialization of
//! `VersionedTransaction` is *not* wire bytes, while newer wincode
//! serialization reportedly is. This subset implements the
//! shortvec wire-bytes shape only and rejects a leading byte
//! `>= 0x80` (v1-transaction discriminator territory / signature
//! count `>= 128`) instead of guessing. Byte-identity with a real
//! leader's deshredded output is not claimed.
//!
//! # Hash primitive
//!
//! This file is standalone (not yet wired into `lib.rs`), so it does
//! not import the crate hash module and does not duplicate SHA-256
//! (no custom crypto). PoH verification takes the caller's SHA-256
//! function — in-tree that is `crate::hash::sha256`, passed in by
//! the caller/tests. Without a hash function,
//! [`poh_linkage_only`] models chain linkage by boundary equality
//! only and labels the chain itself must-prove; it never reports
//! the chain as verified.
//!
//! # Component input
//!
//! `canonical_net::DeshreddedRun` reports `component_ends` as shred
//! indices but concatenates all ledger bytes without per-component
//! byte offsets, so one run containing several components cannot be
//! split into entry batches from that type alone. Callers must
//! deshred per component (or extend that type with byte offsets)
//! and pass one [`ComponentInput`] per data-complete component.

use std::fmt;

/// Label for every result from this module.
pub const ENTRY_DECODE_LABEL: &str = "entry-batch decode + PoH/block accounting subset only: \
    grammar per cited Agave crate source text, transactions as legacy/v0 shortvec wire bytes, \
    not proven against a running reference client or real block bytes, no peer contacted";

/// Exact remaining blockers. Nothing here is canonical compatibility.
pub const ENTRY_DECODE_MUST_PROVE: &[&str] = &[
    "serializer byte-identity: pinned Agave release + reference-generated deshredded entry \
     batches needed to prove the u64le counts + shortvec wire-transaction shape; older bincode \
     VersionedTransaction serialization is not wire bytes and newer wincode behaviour is not \
     pinned from crate source in this tree",
    "v1 transactions inside entries: encoding and acceptance/rejection policy unpinned; a \
     leading tx byte >= 0x80 is rejected as unsupported, never decoded by guesswork",
    "component byte offsets: DeshreddedRun.component_ends are shred indices over concatenated \
     bytes with no per-component byte ranges, so multi-component runs must be deshredded per \
     component (or that type extended) before entry decoding",
    "slot parameters and provenance: ticks-per-slot / hashes-per-tick values, the start hash \
     (parent blockhash), leader schedule, and shred signature/FEC validity are caller-supplied \
     upstream facts this module cannot establish",
    "transaction validity beyond structure: signature verification, full sanitize rules, \
     account loading, and execution semantics are not checked; the wire walk only finds exact \
     transaction boundaries and signatures",
    "differential proof: accept/reject agreement on reference block entry batches (and mutated \
     variants) from a pinned Agave/Firedancer binary; all pins here are source text",
];

/// Minimum serialized entry size: num_hashes + hash + tx_count.
pub const MIN_ENTRY_BYTES: usize = 8 + 32 + 8;
/// Safe lower bound on one wire transaction (1 sig-count byte + one
/// 64-byte signature); used only to reject impossible counts before
/// allocating. The real structural minimum is larger.
pub const MIN_TX_BYTES_LOWER_BOUND: usize = 1 + 64;
/// Solana packet-size ceiling for one serialized transaction.
pub const MAX_TRANSACTION_BYTES: usize = 1232;
/// Default batch ceiling: above the maximum ledger bytes one slot
/// can carry (32,768 shreds x 963 payload bytes ~= 31.5 MiB).
pub const DEFAULT_MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// Default cap on hashes computed during one PoH verification, so a
/// hostile `num_hashes` cannot turn verification into unbounded
/// work. Callers with real slot parameters should set this from
/// ticks-per-slot x hashes-per-tick.
pub const DEFAULT_MAX_POH_HASHES: u64 = 64_000_000;

/// Strict bounds for decoding/encoding. Every count is checked
/// against both its limit and the bytes actually remaining before
/// any allocation proportional to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryDecodeLimits {
    pub max_batch_bytes: usize,
    pub max_entries: u64,
    pub max_transactions_per_entry: u64,
    pub max_transaction_bytes: usize,
    pub max_signatures_per_transaction: u64,
    pub max_account_keys: u64,
    pub max_instructions: u64,
    pub max_address_lookups: u64,
}

impl EntryDecodeLimits {
    /// Hard caps applied regardless of caller-supplied limits.
    pub fn clamped(&self) -> Self {
        let d = Self::default();
        Self {
            max_batch_bytes: self.max_batch_bytes.min(d.max_batch_bytes),
            max_entries: self.max_entries.min(d.max_entries),
            max_transactions_per_entry: self
                .max_transactions_per_entry
                .min(d.max_transactions_per_entry),
            max_transaction_bytes: self.max_transaction_bytes.min(MAX_TRANSACTION_BYTES),
            max_signatures_per_transaction: self.max_signatures_per_transaction.min(64),
            max_account_keys: self.max_account_keys.min(256),
            max_instructions: self.max_instructions.min(65_535),
            max_address_lookups: self.max_address_lookups.min(256),
        }
    }
}
impl Default for EntryDecodeLimits {
    fn default() -> Self {
        Self {
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_entries: 1_000_000,
            max_transactions_per_entry: 1_000_000,
            max_transaction_bytes: MAX_TRANSACTION_BYTES,
            max_signatures_per_transaction: 64,
            max_account_keys: 256,
            max_instructions: 65_535,
            max_address_lookups: 256,
        }
    }
}

/// Errors from entry decoding / PoH verification / reconstruction.
/// Every variant is a fail-closed rejection; no partial batch is
/// returned. Mutated inputs must produce one of these, never panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryDecodeError {
    /// Zero-length input where a batch was required.
    EmptyInput,
    /// Batch longer than the configured ceiling.
    BatchTooLarge { len: usize, limit: usize },
    /// Input ended before the grammar was satisfied.
    Truncated {
        offset: usize,
        needed: usize,
        available: usize,
        what: &'static str,
    },
    /// Bytes remained after an exact-consumption parse.
    TrailingBytes { offset: usize, extra: usize },
    /// A count exceeded its configured limit.
    CountTooLarge {
        what: &'static str,
        count: u64,
        limit: u64,
    },
    /// A count cannot fit in the bytes remaining even at minimum
    /// element size; rejected before allocating for it.
    CountExceedsBytes {
        what: &'static str,
        count: u64,
        remaining: usize,
    },
    /// Shortvec used a longer-than-needed encoding.
    NonCanonicalShortVec { offset: usize },
    /// Shortvec value exceeded the compact-u16 range.
    ShortVecOverflow { offset: usize },
    /// Transaction/message version outside the legacy/v0 subset
    /// (including a leading tx byte `>= 0x80`: v1 territory).
    UnsupportedTransactionVersion { offset: usize, byte: u8 },
    /// One transaction exceeded the packet-size ceiling.
    TransactionTooLarge {
        offset: usize,
        len: usize,
        limit: usize,
    },
    /// Transaction carried zero signatures.
    NoSignatures { offset: usize },
    /// Signature count disagrees with the message header.
    SignatureCountMismatch {
        offset: usize,
        signatures: usize,
        required: usize,
    },
    /// Message header / structure rule violated.
    InvalidMessage { offset: usize, reason: &'static str },
    /// PoH verification would compute more hashes than the budget.
    HashBudgetExceeded { needed: u64, limit: u64 },
    /// Recomputed PoH hash disagrees with the entry's hash.
    PohMismatch {
        entry_index: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// No components supplied for block reconstruction.
    EmptyComponents,
    /// Component shred range is inverted.
    InvalidComponentRange {
        component_index: usize,
        first_shred_index: u32,
        last_shred_index: u32,
    },
    /// Components not in ascending shred order.
    ComponentOutOfOrder { component_index: usize },
    /// Component shred range overlaps the previous component.
    ComponentOverlap { component_index: usize },
    /// Components disagree on slot.
    SlotMismatch {
        component_index: usize,
        expected: u64,
        got: u64,
    },
    /// One component's bytes failed entry decoding.
    ComponentDecode {
        component_index: usize,
        source: Box<EntryDecodeError>,
    },
    /// One transaction supplied for encoding failed the wire walk.
    EncodeTransactionInvalid {
        entry_index: usize,
        transaction_index: usize,
        source: Box<EntryDecodeError>,
    },
}

impl fmt::Display for EntryDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for EntryDecodeError {}

/// Message version of a decoded wire transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryTxVersion {
    Legacy,
    V0,
}

/// One transaction located inside a batch: exact byte range plus
/// the signatures the PoH mixin hashes. Structure only — signatures
/// are not verified and the message is not sanitized beyond the
/// boundary walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedEntryTx {
    /// Byte range within the batch (or within the standalone
    /// transaction bytes when produced by the encoder check).
    pub range: std::ops::Range<usize>,
    /// Byte range of the message part within the same buffer.
    pub message_range: std::ops::Range<usize>,
    pub version: EntryTxVersion,
    pub signatures: Vec<[u8; 64]>,
}

/// Tick vs transaction classification (`is_tick` in the source:
/// transactions empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Tick,
    Transactions,
}

/// One decoded entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedEntry {
    pub index: usize,
    pub num_hashes: u64,
    pub hash: [u8; 32],
    pub kind: EntryKind,
    pub transactions: Vec<DecodedEntryTx>,
    /// Byte range of this entry within the batch.
    pub range: std::ops::Range<usize>,
}

impl DecodedEntry {
    pub fn is_tick(&self) -> bool {
        // Derive from transactions, not caller-set kind, so a
        // hand-built Tick-with-transactions cannot skip mixin.
        self.transactions.is_empty()
    }
    /// True when `kind` agrees with transaction presence.
    pub fn kind_consistent(&self) -> bool {
        (self.kind == EntryKind::Tick) == self.transactions.is_empty()
    }

    /// All signatures in this entry, in wire order: the exact leaf
    /// sequence `hash_transactions` Merkle-hashes.
    pub fn signatures(&self) -> impl Iterator<Item = &[u8; 64]> {
        self.transactions.iter().flat_map(|tx| tx.signatures.iter())
    }
}

/// One decoded entry batch (one data-complete component's ledger
/// bytes, in the intended use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBatch {
    pub entries: Vec<DecodedEntry>,
    pub byte_len: usize,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub transaction_count: u64,
    /// Sum of `num_hashes` over all entries (u128: hostile entries
    /// cannot overflow it at the bounded entry count).
    pub total_num_hashes: u128,
}

impl EntryBatch {
    /// Hash of the last entry, if any: the chain head this batch
    /// claims. Unverified until [`verify_poh_chain`] passes.
    pub fn final_hash(&self) -> Option<[u8; 32]> {
        self.entries.last().map(|entry| entry.hash)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn exact(&mut self, len: usize, what: &'static str) -> Result<&'a [u8], EntryDecodeError> {
        if self.remaining() < len {
            return Err(EntryDecodeError::Truncated {
                offset: self.pos,
                needed: len,
                available: self.remaining(),
                what,
            });
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn peek_u8(&self, what: &'static str) -> Result<u8, EntryDecodeError> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or(EntryDecodeError::Truncated {
                offset: self.pos,
                needed: 1,
                available: 0,
                what,
            })
    }

    fn u8(&mut self, what: &'static str) -> Result<u8, EntryDecodeError> {
        Ok(self.exact(1, what)?[0])
    }

    fn u64_le(&mut self, what: &'static str) -> Result<u64, EntryDecodeError> {
        let b = self.exact(8, what)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(b);
        Ok(u64::from_le_bytes(raw))
    }

    fn array32(&mut self, what: &'static str) -> Result<[u8; 32], EntryDecodeError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.exact(32, what)?);
        Ok(out)
    }

    /// Canonical shortvec (compact-u16): 1-3 bytes, seven payload
    /// bits per byte, little-endian groups, shortest form only.
    fn shortvec(&mut self) -> Result<u16, EntryDecodeError> {
        let offset = self.pos;
        let mut value: u32 = 0;
        for group in 0..3 {
            let byte = self.u8("shortvec")?;
            let low = byte & 0x7f;
            if group == 2 && (byte & 0x80 != 0 || low > 0x03) {
                return Err(EntryDecodeError::ShortVecOverflow { offset });
            }
            value |= u32::from(low) << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err(EntryDecodeError::NonCanonicalShortVec { offset });
                }
                return Ok(value as u16);
            }
        }
        Err(EntryDecodeError::ShortVecOverflow { offset })
    }

    /// Shortvec-counted byte list, skipped after bounds checks.
    fn skip_shortvec_bytes(&mut self, what: &'static str) -> Result<usize, EntryDecodeError> {
        let count = usize::from(self.shortvec()?);
        self.exact(count, what)?;
        Ok(count)
    }
}

fn check_count(count: u64, limit: u64, what: &'static str) -> Result<(), EntryDecodeError> {
    if count > limit {
        return Err(EntryDecodeError::CountTooLarge { what, count, limit });
    }
    Ok(())
}

fn check_count_fits(
    count: u64,
    min_element_bytes: usize,
    remaining: usize,
    what: &'static str,
) -> Result<(), EntryDecodeError> {
    if u128::from(count) * min_element_bytes as u128 > remaining as u128 {
        return Err(EntryDecodeError::CountExceedsBytes {
            what,
            count,
            remaining,
        });
    }
    Ok(())
}

/// Walks one legacy/v0 wire transaction at the reader position and
/// returns its exact extent and signatures. This is a boundary
/// walk plus the header checks a valid transaction always satisfies
/// (signature count equals required signatures, at least one
/// account key and instruction, program index references a static
/// key); it is not full sanitize or signature verification.
fn walk_transaction(
    reader: &mut Reader<'_>,
    limits: &EntryDecodeLimits,
) -> Result<DecodedEntryTx, EntryDecodeError> {
    let start = reader.pos;
    let first = reader.peek_u8("transaction")?;
    if first >= 0x80 {
        // v1 discriminator territory, or a signature count >= 128:
        // outside this subset either way, never guessed.
        return Err(EntryDecodeError::UnsupportedTransactionVersion {
            offset: start,
            byte: first,
        });
    }
    let signature_count = usize::from(reader.shortvec()?);
    if signature_count == 0 {
        return Err(EntryDecodeError::NoSignatures { offset: start });
    }
    check_count(
        signature_count as u64,
        limits.max_signatures_per_transaction,
        "signatures per transaction",
    )?;
    let mut signatures = Vec::with_capacity(signature_count);
    for _ in 0..signature_count {
        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.exact(64, "signature")?);
        signatures.push(signature);
    }

    let message_start = reader.pos;
    let version_byte = reader.peek_u8("message")?;
    let version = if version_byte & 0x80 != 0 {
        if version_byte != 0x80 {
            return Err(EntryDecodeError::UnsupportedTransactionVersion {
                offset: message_start,
                byte: version_byte,
            });
        }
        reader.pos += 1;
        EntryTxVersion::V0
    } else {
        EntryTxVersion::Legacy
    };

    let header = reader.exact(3, "message header")?;
    let (required, readonly_signed, readonly_unsigned) = (
        usize::from(header[0]),
        usize::from(header[1]),
        usize::from(header[2]),
    );
    if required != signature_count {
        return Err(EntryDecodeError::SignatureCountMismatch {
            offset: start,
            signatures: signature_count,
            required,
        });
    }
    // Sanitize parity (fee payer writable signer).
    if required == 0 || readonly_signed >= required {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "readonly signed accounts must leave fee payer writable",
        });
    }

    let account_key_count = usize::from(reader.shortvec()?);
    if account_key_count == 0 {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "no account keys",
        });
    }
    check_count(
        account_key_count as u64,
        limits.max_account_keys.min(64),
        "account keys",
    )?;
    if required > account_key_count {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "required signatures exceed account keys",
        });
    }
    if readonly_unsigned > account_key_count - required {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "readonly unsigned accounts exceed unsigned keys",
        });
    }
    {
        let keys = reader.exact(account_key_count.saturating_mul(32), "account keys")?;
        let mut seen = std::collections::BTreeSet::new();
        for key in keys.as_chunks::<32>().0 {
            if !seen.insert(key) {
                return Err(EntryDecodeError::InvalidMessage {
                    offset: message_start,
                    reason: "duplicate account key",
                });
            }
        }
    }
    reader.exact(32, "recent blockhash")?;

    let instruction_count = usize::from(reader.shortvec()?);
    if instruction_count == 0 {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "no instructions",
        });
    }
    check_count(
        instruction_count as u64,
        limits.max_instructions,
        "instructions",
    )?;
    check_count_fits(
        instruction_count as u64,
        3,
        reader.remaining(),
        "instructions",
    )?;
    let mut instruction_account_indices: Vec<Vec<u8>> = Vec::with_capacity(instruction_count);
    for _ in 0..instruction_count {
        let program_index = usize::from(reader.u8("instruction program index")?);
        if program_index >= account_key_count {
            return Err(EntryDecodeError::InvalidMessage {
                offset: message_start,
                reason: "program index does not reference a static account key",
            });
        }
        let count = usize::from(reader.shortvec()?);
        let indices = reader.exact(count, "instruction account indices")?.to_vec();
        instruction_account_indices.push(indices);
        reader.skip_shortvec_bytes("instruction data")?;
    }

    let mut loaded_count = 0usize;
    if version == EntryTxVersion::V0 {
        let lookup_count = usize::from(reader.shortvec()?);
        check_count(
            lookup_count as u64,
            limits.max_address_lookups,
            "address lookups",
        )?;
        check_count_fits(
            lookup_count as u64,
            34,
            reader.remaining(),
            "address lookups",
        )?;
        let mut seen_tables = std::collections::BTreeSet::new();
        for _ in 0..lookup_count {
            let table = reader.exact(32, "lookup table key")?;
            if !seen_tables.insert(table.to_vec()) {
                return Err(EntryDecodeError::InvalidMessage {
                    offset: message_start,
                    reason: "duplicate lookup table",
                });
            }
            let mut seen_indices = std::collections::BTreeSet::new();
            for what in ["lookup writable indices", "lookup readonly indices"] {
                let count = usize::from(reader.shortvec()?);
                let indices = reader.exact(count, what)?;
                loaded_count = loaded_count.saturating_add(count);
                for index in indices {
                    if !seen_indices.insert(*index) {
                        return Err(EntryDecodeError::InvalidMessage {
                            offset: message_start,
                            reason: "lookup index overlap",
                        });
                    }
                }
            }
        }
    }
    let total_accounts = account_key_count.saturating_add(loaded_count);
    if total_accounts > 64 {
        return Err(EntryDecodeError::InvalidMessage {
            offset: message_start,
            reason: "static plus loaded accounts exceed 64",
        });
    }
    for indices in &instruction_account_indices {
        for index in indices {
            if usize::from(*index) >= total_accounts {
                return Err(EntryDecodeError::InvalidMessage {
                    offset: message_start,
                    reason: "instruction account index out of range",
                });
            }
        }
    }

    let len = reader.pos - start;
    if len > limits.max_transaction_bytes {
        return Err(EntryDecodeError::TransactionTooLarge {
            offset: start,
            len,
            limit: limits.max_transaction_bytes,
        });
    }
    Ok(DecodedEntryTx {
        range: start..reader.pos,
        message_range: message_start..reader.pos,
        version,
        signatures,
    })
}

/// Decodes one entry batch exactly: no trailing bytes, every count
/// bounded by limits and by remaining bytes before allocation.
/// A batch with zero entries (eight zero bytes) decodes as empty;
/// whether that is acceptable for a component is a completeness
/// question answered by [`reconstruct_block`], not hidden here.
pub fn decode_entry_batch(
    bytes: &[u8],
    limits: &EntryDecodeLimits,
) -> Result<EntryBatch, EntryDecodeError> {
    let clamped = limits.clamped();
    let limits = &clamped;
    if bytes.is_empty() {
        return Err(EntryDecodeError::EmptyInput);
    }
    if bytes.len() > limits.max_batch_bytes {
        return Err(EntryDecodeError::BatchTooLarge {
            len: bytes.len(),
            limit: limits.max_batch_bytes,
        });
    }
    let mut reader = Reader::new(bytes);
    let entry_count = reader.u64_le("entry count")?;
    check_count(entry_count, limits.max_entries, "entries")?;
    check_count_fits(entry_count, MIN_ENTRY_BYTES, reader.remaining(), "entries")?;

    let mut entries = Vec::with_capacity(entry_count as usize);
    let mut tick_count: u64 = 0;
    let mut transaction_entry_count: u64 = 0;
    let mut transaction_count: u64 = 0;
    let mut total_num_hashes: u128 = 0;
    for index in 0..entry_count {
        let start = reader.pos;
        let num_hashes = reader.u64_le("num_hashes")?;
        let hash = reader.array32("entry hash")?;
        let tx_count = reader.u64_le("transaction count")?;
        check_count(
            tx_count,
            limits.max_transactions_per_entry,
            "transactions per entry",
        )?;
        check_count_fits(
            tx_count,
            MIN_TX_BYTES_LOWER_BOUND,
            reader.remaining(),
            "transactions per entry",
        )?;
        let mut transactions = Vec::with_capacity(tx_count as usize);
        for _ in 0..tx_count {
            transactions.push(walk_transaction(&mut reader, limits)?);
        }
        let kind = if transactions.is_empty() {
            tick_count += 1;
            EntryKind::Tick
        } else {
            transaction_entry_count += 1;
            EntryKind::Transactions
        };
        transaction_count = transaction_count.saturating_add(tx_count);
        total_num_hashes = total_num_hashes.saturating_add(u128::from(num_hashes));
        entries.push(DecodedEntry {
            index: index as usize,
            num_hashes,
            hash,
            kind,
            transactions,
            range: start..reader.pos,
        });
    }
    if reader.remaining() != 0 {
        return Err(EntryDecodeError::TrailingBytes {
            offset: reader.pos,
            extra: reader.remaining(),
        });
    }
    Ok(EntryBatch {
        entries,
        byte_len: bytes.len(),
        tick_count,
        transaction_entry_count,
        transaction_count,
        total_num_hashes,
    })
}

/// One entry supplied for encoding: hash and transactions are taken
/// as given (encoding does not compute the PoH hash; use
/// [`poh_entry_next_hash`] on a decoded entry to check it).
#[derive(Debug, Clone, Copy)]
pub struct EntryEncodeInput<'a> {
    pub num_hashes: u64,
    pub hash: [u8; 32],
    /// Legacy/v0 wire transaction bytes; each is boundary-checked
    /// with the same walk the decoder uses before encoding.
    pub transactions: &'a [&'a [u8]],
}

/// Encodes an entry batch in the subset grammar. Round-trips with
/// [`decode_entry_batch`] under the same limits.
pub fn encode_entry_batch(
    inputs: &[EntryEncodeInput<'_>],
    limits: &EntryDecodeLimits,
) -> Result<Vec<u8>, EntryDecodeError> {
    let clamped = limits.clamped();
    let limits = &clamped;
    check_count(inputs.len() as u64, limits.max_entries, "entries")?;
    let mut total: usize = 8;
    for (entry_index, input) in inputs.iter().enumerate() {
        check_count(
            input.transactions.len() as u64,
            limits.max_transactions_per_entry,
            "transactions per entry",
        )?;
        total = total.saturating_add(MIN_ENTRY_BYTES);
        for (transaction_index, tx) in input.transactions.iter().enumerate() {
            let mut reader = Reader::new(tx);
            walk_transaction(&mut reader, limits).map_err(|source| {
                EntryDecodeError::EncodeTransactionInvalid {
                    entry_index,
                    transaction_index,
                    source: Box::new(source),
                }
            })?;
            if reader.remaining() != 0 {
                return Err(EntryDecodeError::EncodeTransactionInvalid {
                    entry_index,
                    transaction_index,
                    source: Box::new(EntryDecodeError::TrailingBytes {
                        offset: reader.pos,
                        extra: reader.remaining(),
                    }),
                });
            }
            total = total.saturating_add(tx.len());
        }
    }
    if total > limits.max_batch_bytes {
        return Err(EntryDecodeError::BatchTooLarge {
            len: total,
            limit: limits.max_batch_bytes,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
    for input in inputs {
        out.extend_from_slice(&input.num_hashes.to_le_bytes());
        out.extend_from_slice(&input.hash);
        out.extend_from_slice(&(input.transactions.len() as u64).to_le_bytes());
        for tx in input.transactions {
            out.extend_from_slice(tx);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// PoH hash-chain model
// ---------------------------------------------------------------------

fn hash_concat<F: Fn(&[u8]) -> [u8; 32]>(hash_fn: &F, parts: &[&[u8]]) -> [u8; 32] {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut buf = Vec::with_capacity(len);
    for part in parts {
        buf.extend_from_slice(part);
    }
    hash_fn(&buf)
}

/// `hash_transactions` from the source: Merkle root over every
/// transaction signature in order. Leaf = `sha256(0x00 || sig)`,
/// node = `sha256(0x01 || left || right)`, an odd last node is
/// duplicated; no signatures yields the zero hash. `hash_fn` is the
/// caller's SHA-256 (in-tree: `crate::hash::sha256`).
pub fn poh_hash_transactions_mixin<F: Fn(&[u8]) -> [u8; 32]>(
    signatures: &[[u8; 64]],
    hash_fn: &F,
) -> [u8; 32] {
    if signatures.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = signatures
        .iter()
        .map(|sig| hash_concat(hash_fn, &[&[0u8], sig]))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(hash_concat(hash_fn, &[&[1u8], left, right]));
        }
        level = next;
    }
    level[0]
}

/// Hashes one entry would compute under `next_hash`: zero for a
/// zero-hash tick, otherwise `max(num_hashes, 1)` (a zero-hash
/// transaction entry still performs its record hash in the source
/// rule, even though a canonical producer bumps it to 1).
fn poh_entry_work(entry: &DecodedEntry) -> u64 {
    if entry.is_tick() && entry.num_hashes == 0 {
        0
    } else {
        entry.num_hashes.max(1)
    }
}
/// Merkle mixin hashes (leaves + internal nodes).
fn poh_mixin_work(entry: &DecodedEntry) -> u64 {
    let mut level = entry.signatures().count() as u64;
    if level == 0 {
        return 0;
    }
    let mut total = level;
    while level > 1 {
        level = level.div_ceil(2);
        total = total.saturating_add(level);
    }
    total
}

/// Recomputes one entry's hash from `start_hash` per `next_hash`:
/// `num_hashes - 1` plain hashes, then a tick hash
/// (`sha256(prev)`) or a record hash (`sha256(prev || mixin)`).
/// Fails closed if the work exceeds `max_hashes_to_compute`, before
/// computing anything.
pub fn poh_entry_next_hash<F: Fn(&[u8]) -> [u8; 32]>(
    start_hash: &[u8; 32],
    entry: &DecodedEntry,
    hash_fn: &F,
    max_hashes_to_compute: u64,
) -> Result<[u8; 32], EntryDecodeError> {
    let work = poh_entry_work(entry);
    // One combined budget (entry + mixin hashes).
    let total_work = work.saturating_add(poh_mixin_work(entry));
    if total_work > max_hashes_to_compute {
        return Err(EntryDecodeError::HashBudgetExceeded {
            needed: total_work,
            limit: max_hashes_to_compute,
        });
    }
    if work == 0 {
        return Ok(*start_hash);
    }
    let mut current = *start_hash;
    for _ in 1..work {
        current = hash_fn(&current);
    }
    if entry.is_tick() {
        Ok(hash_fn(&current))
    } else {
        let signatures: Vec<[u8; 64]> = entry.signatures().copied().collect();
        let mixin = poh_hash_transactions_mixin(&signatures, hash_fn);
        Ok(hash_concat(hash_fn, &[&current, &mixin]))
    }
}

/// Non-fatal shape observations during chain verification: shapes a
/// canonical producer does not emit, reported rather than silently
/// accepted or conflated with a hash mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PohIssue {
    /// Tick with `num_hashes == 0`: identity step, advances no time.
    ZeroHashTick { entry_index: usize },
    /// Transaction entry with `num_hashes == 0`: `Entry::new`
    /// bumps this to 1, so the field disagrees with producer shape
    /// even though `next_hash` still defines the hash.
    ZeroHashTransactionEntry { entry_index: usize },
}

/// Result of a fully recomputed PoH chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PohChainReport {
    pub entries_verified: u64,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub transaction_count: u64,
    pub total_num_hashes: u128,
    pub hashes_computed: u64,
    pub start_hash: [u8; 32],
    pub final_hash: [u8; 32],
    pub issues: Vec<PohIssue>,
}

/// Verifies a whole entry sequence against `start_hash` (the parent
/// blockhash / previous entry hash, a caller-supplied upstream
/// fact). Each entry's recomputed hash must equal its claimed hash;
/// the first mismatch is an error naming the entry. Total work is
/// bounded by `max_total_hashes`, checked before each entry.
pub fn verify_poh_chain<F: Fn(&[u8]) -> [u8; 32]>(
    entries: &[DecodedEntry],
    start_hash: &[u8; 32],
    hash_fn: &F,
    max_total_hashes: u64,
) -> Result<PohChainReport, EntryDecodeError> {
    let mut current = *start_hash;
    let mut hashes_computed: u64 = 0;
    let mut report = PohChainReport {
        entries_verified: 0,
        tick_count: 0,
        transaction_entry_count: 0,
        transaction_count: 0,
        total_num_hashes: 0,
        hashes_computed: 0,
        start_hash: *start_hash,
        final_hash: *start_hash,
        issues: Vec::new(),
    };
    for entry in entries {
        let work = poh_entry_work(entry).saturating_add(poh_mixin_work(entry));
        let remaining_budget = max_total_hashes.saturating_sub(hashes_computed);
        let expected = poh_entry_next_hash(&current, entry, hash_fn, remaining_budget).map_err(
            |err| match err {
                EntryDecodeError::HashBudgetExceeded { .. } => {
                    EntryDecodeError::HashBudgetExceeded {
                        needed: hashes_computed.saturating_add(work),
                        limit: max_total_hashes,
                    }
                }
                other => other,
            },
        )?;
        if expected != entry.hash {
            return Err(EntryDecodeError::PohMismatch {
                entry_index: entry.index,
                expected,
                actual: entry.hash,
            });
        }
        if entry.num_hashes == 0 {
            report.issues.push(if entry.is_tick() {
                PohIssue::ZeroHashTick {
                    entry_index: entry.index,
                }
            } else {
                PohIssue::ZeroHashTransactionEntry {
                    entry_index: entry.index,
                }
            });
        }
        hashes_computed = hashes_computed.saturating_add(work);
        report.entries_verified += 1;
        if entry.is_tick() {
            report.tick_count += 1;
        } else {
            report.transaction_entry_count += 1;
        }
        report.transaction_count = report
            .transaction_count
            .saturating_add(entry.transactions.len() as u64);
        report.total_num_hashes = report
            .total_num_hashes
            .saturating_add(u128::from(entry.num_hashes));
        current = entry.hash;
    }
    report.hashes_computed = hashes_computed;
    report.final_hash = current;
    Ok(report)
}

/// Linkage-only model for when no SHA-256 function is available:
/// entries carry no previous-hash field, so without recomputing
/// hashes the only equality available is the claimed final hash
/// against an expected blockhash. This is explicitly **not**
/// verification; the chain interior is must-prove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PohLinkageOnlyReport {
    pub entry_count: u64,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub transaction_count: u64,
    pub total_num_hashes: u128,
    pub claimed_final_hash: Option<[u8; 32]>,
    /// `Some(true/false)` only when an expected final hash was
    /// supplied and at least one entry exists.
    pub matches_expected_final: Option<bool>,
    /// Always this label: the interior chain was not recomputed.
    pub status: &'static str,
}

pub fn poh_linkage_only(
    entries: &[DecodedEntry],
    expected_final_hash: Option<&[u8; 32]>,
) -> PohLinkageOnlyReport {
    let claimed_final_hash = entries.last().map(|entry| entry.hash);
    PohLinkageOnlyReport {
        entry_count: entries.len() as u64,
        tick_count: entries.iter().filter(|entry| entry.is_tick()).count() as u64,
        transaction_entry_count: entries.iter().filter(|entry| !entry.is_tick()).count() as u64,
        transaction_count: entries
            .iter()
            .map(|entry| entry.transactions.len() as u64)
            .sum(),
        total_num_hashes: entries
            .iter()
            .map(|entry| u128::from(entry.num_hashes))
            .sum(),
        matches_expected_final: match (claimed_final_hash, expected_final_hash) {
            (Some(claimed), Some(expected)) => Some(claimed == *expected),
            _ => None,
        },
        claimed_final_hash,
        status: "must-prove: PoH interior not recomputed (no hash function); \
                 boundary equality only, not chain verification",
    }
}

// ---------------------------------------------------------------------
// Component completeness + block reconstruction accounting
// ---------------------------------------------------------------------

/// One data-complete component of a slot, as deshredded: the shred
/// index range it came from, whether its last shred carried the
/// data-complete flag, whether it carried last-in-slot, and its
/// exact ledger bytes (one entry batch).
#[derive(Debug, Clone, Copy)]
pub struct ComponentInput<'a> {
    pub slot: u64,
    pub first_shred_index: u32,
    pub last_shred_index: u32,
    pub data_complete_end: bool,
    pub last_in_slot: bool,
    pub bytes: &'a [u8],
}

/// Caller-supplied slot expectations. Values are upstream facts
/// (genesis/config/feature state); `None` means "not checked",
/// never "assumed canonical".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockExpectations {
    pub expected_ticks: Option<u64>,
    pub hashes_per_tick: Option<u64>,
    /// A complete slot ends on a tick entry.
    pub require_final_tick: bool,
}

impl Default for BlockExpectations {
    fn default() -> Self {
        Self {
            expected_ticks: None,
            hashes_per_tick: None,
            require_final_tick: true,
        }
    }
}

/// Per-component accounting inside a [`BlockReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentReport {
    pub component_index: usize,
    pub first_shred_index: u32,
    pub last_shred_index: u32,
    pub shred_count: u64,
    pub data_complete_end: bool,
    pub last_in_slot: bool,
    pub byte_len: usize,
    pub entry_count: u64,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub transaction_count: u64,
    pub total_num_hashes: u128,
    pub first_entry_hash: Option<[u8; 32]>,
    pub last_entry_hash: Option<[u8; 32]>,
}

impl ComponentReport {
    /// A component is complete when it ends data-complete and
    /// actually carries entries. (Last-in-slot is a block-level
    /// property, not a component one.)
    pub fn is_complete(&self) -> bool {
        self.data_complete_end && self.entry_count > 0
    }
}

/// Why a reconstructed block is not complete. Gaps and shape issues
/// are reported as data; only undecodable bytes, ordering/overlap,
/// and slot disagreement are hard errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockIssue {
    /// Missing shred indices, inclusive range.
    ShredGap {
        missing_first: u32,
        missing_last: u32,
    },
    /// Component does not end on a data-complete shred: its entry
    /// batch may be a prefix of the real component.
    ComponentNotDataComplete { component_index: usize },
    /// Component carried no entries (empty/padding-only bytes).
    EmptyComponent { component_index: usize },
    /// Last-in-slot appeared before the final component.
    LastInSlotEarly { component_index: usize },
    /// Final component does not carry last-in-slot.
    MissingLastInSlot,
    /// No entries in the whole block.
    EmptyBlock,
    /// Final entry is not a tick.
    FinalEntryNotTick,
    /// Tick count disagrees with the caller's expectation. Only
    /// checked under full shred coverage, so a gap cannot cause a
    /// false mismatch.
    TickCountMismatch { expected: u64, got: u64 },
    /// Cumulative `num_hashes` since the previous tick disagrees
    /// with the caller's hashes-per-tick at this tick entry. Only
    /// checked under full shred coverage.
    TickHashCountMismatch {
        entry_index: usize,
        expected: u64,
        got: u128,
    },
    /// Shred index at/above canonical MAX_SHREDS_PER_SLOT.
    ShredIndexOutOfRange {
        component_index: usize,
        last_shred_index: u32,
    },
    /// Component bytes exceed shred payload capacity.
    ComponentBytesExceedShreds {
        component_index: usize,
        byte_len: usize,
        shred_count: u64,
    },
    /// Zero-hash tick present.
    ZeroHashTick { entry_index: usize },
    /// Hashes accumulated after final tick.
    TrailingHashesAfterFinalTick { hashes: u128 },
    /// Transaction fails wire sanitization.
    InvalidTransaction { component_index: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCompleteness {
    Complete,
    Incomplete,
}

/// Whole-block accounting over ordered components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReport {
    pub slot: u64,
    pub components: Vec<ComponentReport>,
    pub entry_count: u64,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub transaction_count: u64,
    pub total_num_hashes: u128,
    pub shreds_present: u64,
    pub first_shred_index: u32,
    pub last_shred_index: u32,
    /// Missing shred ranges, inclusive, in order.
    pub gaps: Vec<(u32, u32)>,
    pub issues: Vec<BlockIssue>,
    pub completeness: BlockCompleteness,
    /// Claimed hash of the final entry present. Meaningful as a
    /// blockhash only when completeness is `Complete` and the PoH
    /// chain verifies from the parent hash.
    pub final_entry_hash: Option<[u8; 32]>,
    pub label: &'static str,
}

impl BlockReport {
    pub fn is_complete(&self) -> bool {
        self.completeness == BlockCompleteness::Complete
    }
}

/// Reconstructs block accounting from components in ascending shred
/// order. Hard errors: empty input, inverted ranges, out-of-order
/// or overlapping components, slot disagreement, undecodable
/// component bytes. Everything else (gaps, missing data-complete /
/// last-in-slot, empty components, final-entry and tick rules) is
/// reported in `issues` with `completeness == Incomplete`, so a
/// partial block still yields honest accounting instead of either
/// a false "complete" or no information at all.
pub fn reconstruct_block(
    components: &[ComponentInput<'_>],
    limits: &EntryDecodeLimits,
    expectations: &BlockExpectations,
) -> Result<BlockReport, EntryDecodeError> {
    if components.is_empty() {
        return Err(EntryDecodeError::EmptyComponents);
    }
    // Aggregate caps checked before any decoding.
    let clamped = limits.clamped();
    if components.len() > 32_768 {
        return Err(EntryDecodeError::CountTooLarge {
            what: "components",
            count: components.len() as u64,
            limit: 32_768,
        });
    }
    let aggregate_bytes: u64 = components
        .iter()
        .map(|c| c.bytes.len() as u64)
        .fold(0u64, u64::saturating_add);
    if aggregate_bytes > clamped.max_batch_bytes as u64 {
        return Err(EntryDecodeError::BatchTooLarge {
            len: aggregate_bytes.min(usize::MAX as u64) as usize,
            limit: clamped.max_batch_bytes,
        });
    }
    let slot = components[0].slot;
    let mut reports: Vec<ComponentReport> = Vec::with_capacity(components.len());
    let mut gaps: Vec<(u32, u32)> = Vec::new();
    let mut issues: Vec<BlockIssue> = Vec::new();
    // Streaming accounting (no retained batches).
    let mut total_entries: u64 = 0;
    let mut total_txs: u64 = 0;
    let mut final_is_tick: Option<bool> = None;
    let mut final_hash: Option<[u8; 32]> = None;
    let mut global_index: usize = 0;
    let mut since_tick: u128 = 0;
    let mut seen_tick = false;
    // Tick-hash mismatches need full coverage, unknown until gaps
    // are known; collect candidates, emit only if no gaps.
    let mut tick_hash_candidates: Vec<BlockIssue> = Vec::new();

    for (component_index, component) in components.iter().enumerate() {
        if component.slot != slot {
            return Err(EntryDecodeError::SlotMismatch {
                component_index,
                expected: slot,
                got: component.slot,
            });
        }
        if component.last_shred_index < component.first_shred_index {
            return Err(EntryDecodeError::InvalidComponentRange {
                component_index,
                first_shred_index: component.first_shred_index,
                last_shred_index: component.last_shred_index,
            });
        }
        if component.last_shred_index >= 32_768 {
            issues.push(BlockIssue::ShredIndexOutOfRange {
                component_index,
                last_shred_index: component.last_shred_index,
            });
        }
        let shred_count = u64::from(component.last_shred_index - component.first_shred_index) + 1;
        if component.bytes.len() as u64 > shred_count.saturating_mul(1_024) {
            issues.push(BlockIssue::ComponentBytesExceedShreds {
                component_index,
                byte_len: component.bytes.len(),
                shred_count,
            });
        }
        if component_index == 0 {
            if component.first_shred_index > 0 {
                gaps.push((0, component.first_shred_index - 1));
            }
        } else {
            let previous = &components[component_index - 1];
            if component.first_shred_index < previous.first_shred_index {
                return Err(EntryDecodeError::ComponentOutOfOrder { component_index });
            }
            if component.first_shred_index <= previous.last_shred_index {
                return Err(EntryDecodeError::ComponentOverlap { component_index });
            }
            if component.first_shred_index > previous.last_shred_index + 1 {
                gaps.push((
                    previous.last_shred_index + 1,
                    component.first_shred_index - 1,
                ));
            }
        }

        let batch = if component.bytes.is_empty() {
            EntryBatch {
                entries: Vec::new(),
                byte_len: 0,
                tick_count: 0,
                transaction_entry_count: 0,
                transaction_count: 0,
                total_num_hashes: 0,
            }
        } else {
            decode_entry_batch(component.bytes, limits).map_err(|source| {
                EntryDecodeError::ComponentDecode {
                    component_index,
                    source: Box::new(source),
                }
            })?
        };
        total_entries = total_entries.saturating_add(batch.entries.len() as u64);
        total_txs = total_txs.saturating_add(batch.transaction_count);
        if total_entries > clamped.max_entries || total_txs > clamped.max_entries {
            return Err(EntryDecodeError::CountTooLarge {
                what: "aggregate entries/transactions",
                count: total_entries.max(total_txs),
                limit: clamped.max_entries,
            });
        }
        // Walk_transaction now enforces sanitize
        // parity, so undecodable/invalid txs hard-error in decode
        // above and can never reach a Complete verdict. (This file
        // is also included standalone by tests, so it cannot call
        // crate::wire::sanitize_transaction here.)
        for entry in &batch.entries {
            if entry.is_tick() && entry.num_hashes == 0 {
                issues.push(BlockIssue::ZeroHashTick {
                    entry_index: global_index,
                });
            }
            since_tick = since_tick.saturating_add(u128::from(entry.num_hashes));
            if entry.is_tick() {
                if let Some(expected) = expectations.hashes_per_tick
                    && since_tick != u128::from(expected)
                {
                    tick_hash_candidates.push(BlockIssue::TickHashCountMismatch {
                        entry_index: global_index,
                        expected,
                        got: since_tick,
                    });
                }
                seen_tick = true;
                since_tick = 0;
            }
            global_index += 1;
        }
        if let Some(last) = batch.entries.last() {
            final_is_tick = Some(last.is_tick());
            final_hash = Some(last.hash);
        }
        if !component.data_complete_end {
            issues.push(BlockIssue::ComponentNotDataComplete { component_index });
        }
        if batch.entries.is_empty() {
            issues.push(BlockIssue::EmptyComponent { component_index });
        }
        if component.last_in_slot && component_index + 1 != components.len() {
            issues.push(BlockIssue::LastInSlotEarly { component_index });
        }
        reports.push(ComponentReport {
            component_index,
            first_shred_index: component.first_shred_index,
            last_shred_index: component.last_shred_index,
            shred_count,
            data_complete_end: component.data_complete_end,
            last_in_slot: component.last_in_slot,
            byte_len: component.bytes.len(),
            entry_count: batch.entries.len() as u64,
            tick_count: batch.tick_count,
            transaction_entry_count: batch.transaction_entry_count,
            transaction_count: batch.transaction_count,
            total_num_hashes: batch.total_num_hashes,
            first_entry_hash: batch.entries.first().map(|entry| entry.hash),
            last_entry_hash: batch.final_hash(),
        });
        // batch dropped here: streaming, not retained.
    }

    for &(missing_first, missing_last) in &gaps {
        issues.push(BlockIssue::ShredGap {
            missing_first,
            missing_last,
        });
    }
    if !components[components.len() - 1].last_in_slot {
        issues.push(BlockIssue::MissingLastInSlot);
    }
    let entry_count: u64 = reports.iter().map(|r| r.entry_count).sum();
    let tick_count: u64 = reports.iter().map(|r| r.tick_count).sum();
    if entry_count == 0 {
        issues.push(BlockIssue::EmptyBlock);
    } else if expectations.require_final_tick && final_is_tick != Some(true) {
        issues.push(BlockIssue::FinalEntryNotTick);
    }
    if gaps.is_empty() {
        if let Some(expected) = expectations.expected_ticks
            && tick_count != expected
        {
            issues.push(BlockIssue::TickCountMismatch {
                expected,
                got: tick_count,
            });
        }
        issues.extend(tick_hash_candidates);
    }
    if seen_tick && since_tick > 0 && !expectations.require_final_tick {
        issues.push(BlockIssue::TrailingHashesAfterFinalTick { hashes: since_tick });
    }
    let completeness = if issues.is_empty() {
        BlockCompleteness::Complete
    } else {
        BlockCompleteness::Incomplete
    };
    Ok(BlockReport {
        slot,
        shreds_present: reports.iter().map(|r| r.shred_count).sum(),
        first_shred_index: components[0].first_shred_index,
        last_shred_index: components[components.len() - 1].last_shred_index,
        entry_count,
        tick_count,
        transaction_entry_count: reports.iter().map(|r| r.transaction_entry_count).sum(),
        transaction_count: reports.iter().map(|r| r.transaction_count).sum(),
        total_num_hashes: reports.iter().map(|r| r.total_num_hashes).sum(),
        gaps,
        issues,
        completeness,
        final_entry_hash: final_hash,
        components: reports,
        label: ENTRY_DECODE_LABEL,
    })
}
