//! Journal compaction and pruning for [`crate::persist`].
//!
//! Compaction folds a prefix of the journal into a new snapshot and
//! prunes those records, keeping only a retained suffix chosen by a
//! [`RetentionPolicy`] (last N entries and/or a maximum encoded byte
//! budget). The pruned prefix is not silently forgotten: an
//! [`AnchorProof`] records how many records were pruned in total, the
//! `record_hash` of the last pruned record, the state root and
//! `next_seq` of the folded snapshot, and a domain-separated integrity
//! hash over those fields. The first retained record's `prev_hash`
//! must equal the anchor's last-pruned hash, so the retained suffix
//! hash-chains to exactly the history that was folded away.
//!
//! # Why this module has its own file-format layer
//!
//! [`crate::persist::read_journal`] and [`crate::persist::Journal::open`]
//! require the first record's `prev_hash` to be
//! [`crate::persist::GENESIS_HASH`], so neither can read or extend a
//! pruned journal. Retained records keep byte-identical encoding to
//! the original journal file; only the expected first `prev_hash`
//! changes from genesis to the anchor hash. The record *parser* is
//! shared with `persist` as `pub(crate)`, so framing/bounds live in
//! one place; this module still encodes record payloads itself (for
//! hash recomputation and retained-journal encoding) using the same
//! documented domain string.
//!
//! # Formats
//!
//! Snapshot: unchanged [`crate::persist`] snapshot format.
//!
//! Retained journal: unchanged journal record framing
//! (`payload_len: u64 LE || payload || record_hash: 32`), with the
//! first record chained to the anchor instead of genesis. An empty
//! file is zero retained records.
//!
//! Anchor file (all integers little-endian, exactly 184 bytes):
//!
//! ```text
//! magic:            b"SHCANC02" (8 bytes; legacy v1 SHCANC01,
//!                   120 bytes, decodes for inspection but does not
//!                   bind the snapshot and never verifies as a set)
//! pruned_count:     u64 (cumulative records folded since genesis)
//! last_pruned_hash: 32 bytes (GENESIS_HASH iff pruned_count == 0)
//! folded_root:      32 bytes (state root of the folded snapshot)
//! next_seq:         u64 (next_seq of the folded snapshot)
//! seen_hash:        32 bytes (hash of the folded seen-set)
//! snapshot_hash:    32 bytes (hash of the canonical snapshot bytes)
//! proof_hash:       32 bytes = hash_domain(b"shc/compact-anchor/v1",
//!                   &[magic, pruned_count LE, last_pruned_hash,
//!                     folded_root, next_seq LE, seen_hash,
//!                     snapshot_hash])
//! ```
//!
//! # Verification
//!
//! [`compact`] verifies the input hash chain, replays the folded
//! prefix onto the base snapshot, replays the retained suffix onto
//! the folded snapshot, and refuses to return a result unless the
//! final root after compaction equals the root before it (the last
//! journal record's `expected_root`, itself checked batch-by-batch
//! during replay). [`verify_compacted`] / [`verify_files`] check the
//! anchor integrity hash, that the anchor's root and `next_seq` match
//! the snapshot, that the retained chain links to the anchor and
//! every record hash recomputes, and that replaying the retained
//! suffix reproduces every recorded root. Corruption in any of the
//! three artifacts is an error, never silently accepted history.
//!
//! # Atomicity and crash recovery
//!
//! Three files cannot be renamed as one, so [`compact_files`] uses
//! generations beside the live paths (see
//! [`CompactPaths::next_paths`] / [`CompactPaths::previous_paths`]):
//!
//! 1. The live set must verify first; a mixed live set is refused
//!    with instructions to recover, so recovery material is never
//!    overwritten by a new compaction.
//! 2. The full new set is written to the `.next` generation (each
//!    file temp + sync + rename) and re-verified *from disk*
//!    (decode, chain, retained replay to the pre-compaction root)
//!    before any live file is touched.
//! 3. The current live set is copied to the `.prev` generation.
//! 4. Only then are live files replaced from `.next` — snapshot,
//!    journal, anchor last as the commit marker — by copy, so the
//!    `.next` generation stays intact until the live set verifies.
//!
//! A crash before step 4 leaves the old live set valid. A crash
//! during step 4 can leave a mixed live set, but both complete
//! generations survive beside it: [`recover_compacted_files`]
//! finishes the `.next` generation if it verifies, otherwise
//! restores `.prev`, and reports exactly which it did. Recovery is
//! explicit, never automatic on load. All reads are size-capped
//! before allocation (snapshot/journal caps from `persist`, anchor
//! exactly 184 bytes in v2). A torn retained-journal tail is salvaged the
//! same way as a plain journal:
//! [`salvage_retained_journal`] /
//! [`truncate_retained_journal_to_valid`].
//!
//! # Tamper-evidence, not authentication
//!
//! All hashes here are unkeyed integrity checks, exactly as in
//! `persist`. They detect corruption and casual tampering. They do
//! **not** authenticate who wrote the files: an attacker who rewrites
//! snapshot, journal, and anchor consistently (recomputing every
//! hash) produces a set that verifies. Likewise, rolling the whole
//! set back to an older consistent state, or truncating the retained
//! tail to an earlier prefix, verifies as valid shorter history —
//! the anchor deliberately does not bind the retained count or head,
//! so that appends do not invalidate it. The `.prev` generation is
//! itself such an older consistent set: restoring it is a rollback
//! and is therefore explicit and reported, never silent. The
//! snapshot's seen-transaction set is never pruned: dropping it would
//! let already-executed transactions be accepted again after a
//! restart.
//!
//! Authentication is layered on top, opt-in and explicit, exactly
//! as in `persist`: a [`SignedCompactionManifest`] is an Ed25519
//! signature by an operator key (held outside the data directory)
//! over a hash-chained manifest binding genesis, the full anchor,
//! retained record count/head, and the replayed final root/next_seq.
//! [`verify_compacted_against_manifest`] refuses a forged or
//! substituted set whose unkeyed hashes are self-consistent, and
//! [`check_compaction_manifest_not_rolled_back`] /
//! [`verify_compaction_manifest_chain`] refuse replaying an older
//! signed manifest against an operator high-water mark kept outside
//! the data directory. Exact remaining blockers: key custody and
//! rotation are the caller's (this module neither stores nor
//! zeroizes the seed), startup code must actually pin the signer,
//! genesis, and high-water manifest for authentication to mean
//! anything, and unsigned sets remain tamper-evident only.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::auth::{sign_message, verify_signature};
use crate::hash::{Sha256, hash_domain, to_hex};
use crate::persist::{
    GENESIS_HASH, JournalRecord, JournalSalvage, JournalTruncation, MAX_JOURNAL_FILE_BYTES,
    MAX_JOURNAL_TX, MAX_JOURNAL_TXS, MAX_RECORD_PAYLOAD, MAX_SNAPSHOT_FILE_BYTES, PinnedSigner,
    Snapshot, acquire_save_lock, atomic_write_bytes, decode_snapshot, encode_snapshot,
    ensure_file_unchanged, ensure_file_unchanged_fingerprint, ensure_path_names_identity,
    file_fingerprint, file_identity, is_weak_seed, load_snapshot, open_no_follow,
    open_no_follow_access, parse_journal_prefix, previous_generation_path, read_file_bounded,
    read_file_bounded_handle, read_journal, replay, salvage_journal_bytes, snapshot_of,
    tighten_owner_only, truncate_journal_to_valid_from,
};
use crate::types::AccountId;

/// Anchor magic + version tag.
const ANCHOR_MAGIC: &[u8; 8] = b"SHCANC01";
/// Anchor v2: additionally binds seen-set hash + snapshot hash.
const ANCHOR_MAGIC_V2: &[u8; 8] = b"SHCANC02";
/// Domain separator for the anchor proof hash.
const ANCHOR_DOMAIN: &[u8] = b"shc/compact-anchor/v1";
/// Journal record hash domain. Duplicated from `persist` (where it is
/// private); must stay identical or retained records will not verify
/// against their original `record_hash` values.
const JOURNAL_DOMAIN: &[u8] = b"shc/journal-record/v1";
/// Exact encoded anchor size.
const ANCHOR_LEN: usize = 8 + 8 + 32 + 32 + 8 + 32;
const ANCHOR_LEN_V2: usize = ANCHOR_LEN + 64;
/// Anchor files are exactly this many bytes; [`load_anchor`] rejects
/// anything larger from metadata, before reading.
pub const ANCHOR_FILE_BYTES: u64 = ANCHOR_LEN_V2 as u64;

/// How much of the journal tail to retain after compaction.
///
/// Both limits apply together: the retained suffix is the largest
/// suffix satisfying every set limit, so the result respects the
/// stricter of the two. `None` means no limit on that dimension;
/// both `None` retains everything (compaction folds nothing).
/// `max_retained_bytes` counts encoded journal record bytes only
/// (length prefix + payload + record hash), not the snapshot or
/// anchor. A single record larger than the byte budget is folded
/// too: the budget is never exceeded to keep one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetentionPolicy {
    pub keep_last_entries: Option<usize>,
    pub max_retained_bytes: Option<u64>,
}

impl RetentionPolicy {
    /// Fold every record into the snapshot; retain none.
    pub fn fold_all() -> Self {
        Self {
            keep_last_entries: Some(0),
            max_retained_bytes: None,
        }
    }

    /// Retain at most the last `entries` records.
    pub fn keep_last(entries: usize) -> Self {
        Self {
            keep_last_entries: Some(entries),
            max_retained_bytes: None,
        }
    }

    /// Retain the largest suffix fitting in `bytes` encoded bytes.
    pub fn max_bytes(bytes: u64) -> Self {
        Self {
            keep_last_entries: None,
            max_retained_bytes: Some(bytes),
        }
    }
}

/// Encoded size of one journal record in the file framing
/// (`payload_len` + payload + `record_hash`).
pub fn record_encoded_len(record: &JournalRecord) -> u64 {
    // payload = seq_start(8) + prev_hash(32) + expected_root(32)
    //         + tx_count(8) + per tx (len 8 + bytes)
    let mut len: u64 = 8 + 80 + 32;
    for tx in &record.wire_txs {
        len = len.saturating_add(8).saturating_add(tx.len() as u64);
    }
    len
}

/// Number of trailing records `policy` retains from `records`.
pub fn retained_count(records: &[JournalRecord], policy: &RetentionPolicy) -> usize {
    let mut keep = records.len();
    if let Some(entries) = policy.keep_last_entries {
        keep = keep.min(entries);
    }
    if let Some(max_bytes) = policy.max_retained_bytes {
        let mut fit = 0usize;
        let mut bytes: u64 = 0;
        for record in records.iter().rev() {
            bytes = bytes.saturating_add(record_encoded_len(record));
            if bytes > max_bytes {
                break;
            }
            fit += 1;
        }
        keep = keep.min(fit);
    }
    keep
}

/// Hash-chain anchor left behind by pruning: proof of what was folded
/// into the snapshot, in the tamper-evidence sense described in the
/// module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorProof {
    /// Cumulative records folded into the snapshot since genesis.
    pub pruned_count: u64,
    /// `record_hash` of the last pruned record, or
    /// [`GENESIS_HASH`] when nothing has been pruned. The first
    /// retained record's `prev_hash` must equal this.
    pub last_pruned_hash: [u8; 32],
    /// State root of the folded snapshot (the root *before* the
    /// retained suffix replays).
    pub folded_root: [u8; 32],
    /// `next_seq` of the folded snapshot.
    pub next_seq: u64,
    /// Hash of the folded snapshot's seen-transaction set.
    /// Zero only in legacy v1 anchors, which no longer bind.
    pub seen_hash: [u8; 32],
    /// Hash of the full canonical snapshot encoding.
    pub snapshot_hash: [u8; 32],
    /// Integrity hash over the fields above; see module docs.
    pub proof_hash: [u8; 32],
}

impl AnchorProof {
    /// Build an anchor with its proof hash computed.
    /// Legacy unbound anchor (seen/snapshot hash zero). It verifies
    /// integrity but does NOT bind a snapshot; use
    /// [`Self::bound_to`] / [`Self::genesis`].
    pub fn new(
        pruned_count: u64,
        last_pruned_hash: [u8; 32],
        folded_root: [u8; 32],
        next_seq: u64,
    ) -> Self {
        Self::with_binding(
            pruned_count,
            last_pruned_hash,
            folded_root,
            next_seq,
            [0; 32],
            [0; 32],
        )
    }

    fn with_binding(
        pruned_count: u64,
        last_pruned_hash: [u8; 32],
        folded_root: [u8; 32],
        next_seq: u64,
        seen_hash: [u8; 32],
        snapshot_hash: [u8; 32],
    ) -> Self {
        let proof_hash = anchor_proof_hash(
            pruned_count,
            &last_pruned_hash,
            &folded_root,
            next_seq,
            &seen_hash,
            &snapshot_hash,
        );
        Self {
            pruned_count,
            last_pruned_hash,
            folded_root,
            next_seq,
            seen_hash,
            snapshot_hash,
            proof_hash,
        }
    }

    /// Anchor bound to the exact folded snapshot: root,
    /// next_seq, seen-set hash, and full snapshot hash.
    pub fn bound_to(pruned_count: u64, last_pruned_hash: [u8; 32], snapshot: &Snapshot) -> Self {
        Self::with_binding(
            pruned_count,
            last_pruned_hash,
            snapshot.state_root(),
            snapshot.next_seq,
            snapshot_seen_hash(snapshot),
            snapshot_full_hash(snapshot),
        )
    }

    /// Anchor for an unpruned journal on top of `snapshot`.
    pub fn genesis(snapshot: &Snapshot) -> Self {
        Self::bound_to(0, GENESIS_HASH, snapshot)
    }

    /// Check the proof hash and the pruned-count/genesis consistency.
    pub fn verify_integrity(&self) -> Result<(), String> {
        let computed = anchor_proof_hash(
            self.pruned_count,
            &self.last_pruned_hash,
            &self.folded_root,
            self.next_seq,
            &self.seen_hash,
            &self.snapshot_hash,
        );
        if computed != self.proof_hash {
            return Err(format!(
                "anchor proof hash mismatch: stored {}, computed {} (corruption or tampering)",
                to_hex(&self.proof_hash),
                to_hex(&computed)
            ));
        }
        if self.pruned_count == 0 && self.last_pruned_hash != GENESIS_HASH {
            return Err(
                "anchor inconsistency: pruned_count is 0 but last_pruned_hash is not genesis"
                    .to_string(),
            );
        }
        if self.pruned_count > 0 && self.last_pruned_hash == GENESIS_HASH {
            return Err(
                "anchor inconsistency: records were pruned but last_pruned_hash is genesis"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn anchor_proof_hash(
    pruned_count: u64,
    last_pruned_hash: &[u8; 32],
    folded_root: &[u8; 32],
    next_seq: u64,
    seen_hash: &[u8; 32],
    snapshot_hash: &[u8; 32],
) -> [u8; 32] {
    hash_domain(
        ANCHOR_DOMAIN,
        &[
            ANCHOR_MAGIC_V2,
            &pruned_count.to_le_bytes(),
            last_pruned_hash,
            folded_root,
            &next_seq.to_le_bytes(),
            seen_hash,
            snapshot_hash,
        ],
    )
}

/// Seen-set hash identical to `RestartState::seen_hash` derivation.
pub fn snapshot_seen_hash(snapshot: &Snapshot) -> [u8; 32] {
    let mut seen = snapshot.seen.clone();
    seen.sort_unstable();
    seen.dedup();
    let mut bytes = Vec::with_capacity(seen.len() * 32);
    for id in &seen {
        bytes.extend_from_slice(id);
    }
    hash_domain(
        b"shc/seen-set/v1",
        &[&(seen.len() as u64).to_le_bytes(), &bytes],
    )
}

pub fn snapshot_full_hash(snapshot: &Snapshot) -> [u8; 32] {
    hash_domain(b"shc/snapshot-hash/v1", &[&encode_snapshot(snapshot)])
}

/// Encode an anchor in the format described in the module docs.
pub fn encode_anchor(anchor: &AnchorProof) -> Vec<u8> {
    // Unbound legacy anchor stays v1, never silently upgraded.
    if anchor.seen_hash == [0; 32] && anchor.snapshot_hash == [0; 32] {
        let mut out = Vec::with_capacity(ANCHOR_LEN);
        out.extend_from_slice(ANCHOR_MAGIC);
        out.extend_from_slice(&anchor.pruned_count.to_le_bytes());
        out.extend_from_slice(&anchor.last_pruned_hash);
        out.extend_from_slice(&anchor.folded_root);
        out.extend_from_slice(&anchor.next_seq.to_le_bytes());
        let v1_proof = hash_domain(
            ANCHOR_DOMAIN,
            &[
                ANCHOR_MAGIC,
                &anchor.pruned_count.to_le_bytes(),
                &anchor.last_pruned_hash,
                &anchor.folded_root,
                &anchor.next_seq.to_le_bytes(),
            ],
        );
        out.extend_from_slice(&v1_proof);
        return out;
    }
    let mut out = Vec::with_capacity(ANCHOR_LEN_V2);
    out.extend_from_slice(ANCHOR_MAGIC_V2);
    out.extend_from_slice(&anchor.pruned_count.to_le_bytes());
    out.extend_from_slice(&anchor.last_pruned_hash);
    out.extend_from_slice(&anchor.folded_root);
    out.extend_from_slice(&anchor.next_seq.to_le_bytes());
    out.extend_from_slice(&anchor.seen_hash);
    out.extend_from_slice(&anchor.snapshot_hash);
    out.extend_from_slice(&anchor.proof_hash);
    out
}

/// Decode and verify an anchor: exact length, magic, proof hash, and
/// pruned-count/genesis consistency.
pub fn decode_anchor(bytes: &[u8]) -> Result<AnchorProof, String> {
    if bytes.len() == ANCHOR_LEN && &bytes[..8] == ANCHOR_MAGIC {
        // Legacy v1: decode for inspection, but seen/snapshot are
        // unbound (zero) and verify_anchor_binding refuses it.
        // Proof hash was over v1 fields; recompute v2 proof over
        // zero binding after checking v1 integrity.
        let pruned_count = u64::from_le_bytes(bytes[8..16].try_into().expect("8-byte slice"));
        let last_pruned_hash: [u8; 32] = bytes[16..48].try_into().expect("32-byte slice");
        let folded_root: [u8; 32] = bytes[48..80].try_into().expect("32-byte slice");
        let next_seq = u64::from_le_bytes(bytes[80..88].try_into().expect("8-byte slice"));
        let proof_hash: [u8; 32] = bytes[88..120].try_into().expect("32-byte slice");
        let v1_proof = hash_domain(
            ANCHOR_DOMAIN,
            &[
                ANCHOR_MAGIC,
                &pruned_count.to_le_bytes(),
                &last_pruned_hash,
                &folded_root,
                &next_seq.to_le_bytes(),
            ],
        );
        if v1_proof != proof_hash {
            return Err("legacy anchor proof hash mismatch".to_string());
        }
        let anchor = AnchorProof::new(pruned_count, last_pruned_hash, folded_root, next_seq);
        anchor.verify_integrity()?;
        return Ok(anchor);
    }
    if bytes.len() != ANCHOR_LEN_V2 {
        return Err(format!(
            "bad anchor length: {} bytes, expected exactly {ANCHOR_LEN_V2}",
            bytes.len()
        ));
    }
    if &bytes[..8] != ANCHOR_MAGIC_V2 {
        return Err("bad anchor magic: not a SHCANC02 anchor".to_string());
    }
    let pruned_count = u64::from_le_bytes(bytes[8..16].try_into().expect("8-byte slice"));
    let last_pruned_hash: [u8; 32] = bytes[16..48].try_into().expect("32-byte slice");
    let folded_root: [u8; 32] = bytes[48..80].try_into().expect("32-byte slice");
    let next_seq = u64::from_le_bytes(bytes[80..88].try_into().expect("8-byte slice"));
    let seen_hash: [u8; 32] = bytes[88..120].try_into().expect("32-byte slice");
    let snapshot_hash: [u8; 32] = bytes[120..152].try_into().expect("32-byte slice");
    let proof_hash: [u8; 32] = bytes[152..184].try_into().expect("32-byte slice");
    let anchor = AnchorProof {
        pruned_count,
        last_pruned_hash,
        folded_root,
        next_seq,
        seen_hash,
        snapshot_hash,
        proof_hash,
    };
    anchor.verify_integrity()?;
    Ok(anchor)
}

/// Load and verify an anchor file. Size is capped at exactly
/// [`ANCHOR_FILE_BYTES`] before reading.
pub fn load_anchor(path: &Path) -> Result<AnchorProof, String> {
    let bytes = read_file_bounded(path, ANCHOR_FILE_BYTES, "anchor")?;
    decode_anchor(&bytes)
}

/// Save an anchor without destroying the last valid one: the anchor
/// must verify and round-trip before the destination is touched, and
/// a currently-valid anchor is first preserved at
/// `<path>.prev`. Then temp + sync + rename.
pub fn save_anchor(path: &Path, anchor: &AnchorProof) -> Result<(), String> {
    // Same discipline as save_snapshot. Previously this
    // had no previous-generation floor (deleting the primary or
    // swapping primary/.prev let an older/forked anchor in and
    // then overwrote the newer .prev), treated every stat error
    // as absence (overwriting an unvalidated primary), and
    // renamed with no unchanged re-check against a
    // non-cooperating writer.
    let _lock = acquire_save_lock(path).map_err(|e| e.to_string())?;
    anchor.verify_integrity()?;
    let bytes = encode_anchor(anchor);
    if decode_anchor(&bytes)? != *anchor {
        return Err("refusing to save anchor: encoded anchor would not load".to_string());
    }
    let behind = |a: &AnchorProof, b: &AnchorProof| {
        a.pruned_count < b.pruned_count || a.next_seq < b.next_seq
    };
    let same_progress = |a: &AnchorProof, b: &AnchorProof| {
        a.pruned_count == b.pruned_count && a.next_seq == b.next_seq
    };
    // Same `next_seq` must bind the identical folded
    // snapshot. The progress pair alone let a `pruned_count`
    // bump install an anchor bound to a different folded
    // snapshot at the same `next_seq` -- re-anchoring the
    // retained journal to forked state -- or downgrade a bound
    // anchor to a legacy unbound one (seen/snapshot binding
    // silently dropped). Folding rejected batches (pruned
    // grows, folded snapshot identical) and upgrading a legacy
    // anchor to a bound one for the same folded root remain
    // legitimate.
    let same_seq_folded_fork = |a: &AnchorProof, b: &AnchorProof| {
        a.next_seq == b.next_seq
            && (a.folded_root != b.folded_root
                || (b.seen_hash != [0; 32] && a.seen_hash != b.seen_hash)
                || (b.snapshot_hash != [0; 32] && a.snapshot_hash != b.snapshot_hash))
    };
    let previous = previous_generation_path(path);
    enum PrevState {
        Absent,
        Fingerprint(([u8; 32], u64), Box<Option<AnchorProof>>),
        Unreadable,
    }
    let prev_state = match std::fs::symlink_metadata(&previous) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => PrevState::Absent,
        Err(_) => PrevState::Unreadable,
        Ok(_) => match read_file_bounded(&previous, ANCHOR_FILE_BYTES, "anchor") {
            Ok(prev_bytes) => PrevState::Fingerprint(
                file_fingerprint(&prev_bytes),
                Box::new(decode_anchor(&prev_bytes).ok()),
            ),
            Err(_) => PrevState::Unreadable,
        },
    };
    if let PrevState::Fingerprint(_, prev_box) = &prev_state
        && let Some(prev_anchor) = prev_box.as_ref()
        && (behind(anchor, prev_anchor)
            || (same_progress(anchor, prev_anchor) && *anchor != *prev_anchor)
            // Pruned bump cannot launder a
            // same-`next_seq` folded-snapshot fork of `.prev`.
            || same_seq_folded_fork(anchor, prev_anchor))
    {
        return Err(format!(
            "refusing to save anchor {}: candidate rolls back or forks the previous generation; move the previous generation aside explicitly to force",
            path.display()
        ));
    }
    let ensure_prev_unchanged = |prev_state: &PrevState| -> Result<(), String> {
        match prev_state {
            PrevState::Absent => ensure_file_unchanged_fingerprint(
                &previous,
                None,
                ANCHOR_FILE_BYTES,
                "previous anchor",
            )
            .map_err(|e| e.to_string()),
            PrevState::Fingerprint(fingerprint, _) => ensure_file_unchanged_fingerprint(
                &previous,
                Some(*fingerprint),
                ANCHOR_FILE_BYTES,
                "previous anchor",
            )
            .map_err(|e| e.to_string()),
            PrevState::Unreadable => {
                let now_loadable = read_file_bounded(&previous, ANCHOR_FILE_BYTES, "anchor")
                    .is_ok_and(|b| decode_anchor(&b).is_ok());
                if now_loadable {
                    Err(format!(
                        "previous anchor {} became loadable during save; refusing to overwrite it",
                        previous.display()
                    ))
                } else {
                    Ok(())
                }
            }
        }
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, None, ANCHOR_FILE_BYTES, "anchor")
                .map_err(|e| e.to_string())?;
            atomic_write(path, &bytes)
        }
        Err(e) => Err(format!(
            "refusing to save anchor {}: cannot stat existing primary ({e}); move it aside explicitly to force",
            path.display()
        )),
        Ok(_) => {
            let existing = read_file_bounded(path, ANCHOR_FILE_BYTES, "anchor").map_err(|e| {
                format!(
                    "refusing to save anchor {}: existing cannot be validated ({e})",
                    path.display()
                )
            })?;
            let existing_anchor = decode_anchor(&existing).map_err(|e| {
                format!(
                    "refusing to save anchor {}: existing does not decode ({e})",
                    path.display()
                )
            })?;
            if bytes == existing {
                // Idempotent re-save: preserve a loadable
                // previous generation; only create/repair .prev
                // when missing or unloadable.
                let previous_loadable =
                    matches!(&prev_state, PrevState::Fingerprint(_, b) if b.is_some());
                if !previous_loadable {
                    ensure_prev_unchanged(&prev_state)?;
                    ensure_file_unchanged(path, Some(&existing), ANCHOR_FILE_BYTES, "anchor")
                        .map_err(|e| e.to_string())?;
                    atomic_write(&previous, &existing)?;
                }
                return Ok(());
            }
            // Monotonic/fork discipline, as in save_snapshot:
            // an older anchor over a newer one is a rollback,
            // and equal progress with different binding is a fork.
            if behind(anchor, &existing_anchor) {
                return Err(format!(
                    "refusing to save anchor {}: progress (pruned_count {}, next_seq {}) is behind existing (pruned_count {}, next_seq {}) (rollback)",
                    path.display(),
                    anchor.pruned_count,
                    anchor.next_seq,
                    existing_anchor.pruned_count,
                    existing_anchor.next_seq
                ));
            }
            if same_progress(anchor, &existing_anchor) && *anchor != existing_anchor {
                return Err(format!(
                    "refusing to save anchor {}: same pruned_count/next_seq as existing anchor but different binding (fork)",
                    path.display()
                ));
            }
            // A pruned-count bump is not sequence
            // progress, so it cannot bind a different folded
            // snapshot (or drop the binding) at the same
            // `next_seq`.
            if same_seq_folded_fork(anchor, &existing_anchor) {
                return Err(format!(
                    "refusing to save anchor {}: same next_seq {} as existing anchor but different folded snapshot/binding (fork; pruned-count progress does not launder it)",
                    path.display(),
                    anchor.next_seq
                ));
            }
            // Never copy an older/forked primary over a newer
            // loadable .prev (swapped-pair crash window).
            let primary_dominates_prev = match &prev_state {
                PrevState::Fingerprint(prev_fingerprint, prev_box) => match prev_box.as_ref() {
                    Some(prev_anchor) => {
                        (!behind(&existing_anchor, prev_anchor)
                            && !same_progress(&existing_anchor, prev_anchor)
                            // A primary forked from
                            // `.prev` at the same `next_seq`
                            // (pruned bumped) does not dominate
                            // it; copying it over would destroy
                            // the unforked generation.
                            && !same_seq_folded_fork(&existing_anchor, prev_anchor))
                            || file_fingerprint(&existing) == *prev_fingerprint
                    }
                    None => true,
                },
                PrevState::Absent | PrevState::Unreadable => true,
            };
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, Some(&existing), ANCHOR_FILE_BYTES, "anchor")
                .map_err(|e| e.to_string())?;
            if primary_dominates_prev {
                atomic_write(&previous, &existing)?;
                ensure_file_unchanged(path, Some(&existing), ANCHOR_FILE_BYTES, "anchor")
                    .map_err(|e| e.to_string())?;
            }
            atomic_write(path, &bytes)
        }
    }
}

/// Encode one record's payload, byte-identical to `persist`'s journal
/// payload (see module docs on the duplicated codec).
fn encode_record_payload(record: &JournalRecord) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&record.seq_start.to_le_bytes());
    payload.extend_from_slice(&record.prev_hash);
    payload.extend_from_slice(&record.expected_root);
    payload.extend_from_slice(&(record.wire_txs.len() as u64).to_le_bytes());
    for tx in &record.wire_txs {
        payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        payload.extend_from_slice(tx);
    }
    payload
}

/// Recompute a record's hash from its fields.
fn compute_record_hash(record: &JournalRecord) -> [u8; 32] {
    hash_domain(JOURNAL_DOMAIN, &[&encode_record_payload(record)])
}

/// Verify a record sequence hash-chains from `first_prev`: every
/// `prev_hash` links to the previous `record_hash`, every
/// `record_hash` recomputes from the record's fields, and sequence
/// continuity holds between records (each `seq_start` within the
/// previous record's `seq_start..=seq_start + wire_txs.len()`, no
/// sequence-space overflow) -- the same validity definition the
/// file parser enforces. The first record's `seq_start` is
/// unconstrained here (snapshot/anchor pairing binds it; see
/// [`verify_anchor_binding`]).
///
/// This checked hashes only, so hash-valid but
/// sequence-discontinuous/overflowing records -- refused by
/// `parse_retained_journal` -- verified here, and therefore
/// passed `verify_anchor_binding` / `load_compacted`, which do
/// not replay.
pub fn verify_chain(records: &[JournalRecord], first_prev: [u8; 32]) -> Result<(), String> {
    // Same bounds the file parser enforces, checked before any
    // payload is re-encoded for hashing: hand-built records must
    // not make verification allocate/copy past the journal caps.
    if records.len() > crate::persist::MAX_JOURNAL_RECORDS {
        return Err(format!(
            "journal record count {} exceeds max {}",
            records.len(),
            crate::persist::MAX_JOURNAL_RECORDS
        ));
    }
    let mut expected_prev = first_prev;
    let mut next_seq_range: Option<(u64, u64)> = None;
    for (index, record) in records.iter().enumerate() {
        if record.wire_txs.len() as u64 > MAX_JOURNAL_TXS {
            return Err(format!(
                "journal record {index} tx_count {} exceeds max {MAX_JOURNAL_TXS}",
                record.wire_txs.len()
            ));
        }
        let mut payload_len: u64 = 80;
        for (i, tx) in record.wire_txs.iter().enumerate() {
            if tx.len() as u64 > MAX_JOURNAL_TX {
                return Err(format!(
                    "journal record {index} tx {i} len {} exceeds max {MAX_JOURNAL_TX}",
                    tx.len()
                ));
            }
            payload_len += 8 + tx.len() as u64;
        }
        if payload_len > MAX_RECORD_PAYLOAD {
            return Err(format!(
                "journal record {index} payload {payload_len} bytes exceeds max {MAX_RECORD_PAYLOAD}"
            ));
        }
        if record.prev_hash != expected_prev {
            return Err(format!(
                "journal record {index} chain break: prev_hash {}, expected {}",
                to_hex(&record.prev_hash),
                to_hex(&expected_prev)
            ));
        }
        let computed = compute_record_hash(record);
        if computed != record.record_hash {
            return Err(format!(
                "journal record {index} hash mismatch: stored {}, computed {} (corruption or tampering)",
                to_hex(&record.record_hash),
                to_hex(&computed)
            ));
        }
        if let Some((low, high)) = next_seq_range
            && (record.seq_start < low || record.seq_start > high)
        {
            return Err(format!(
                "journal record {index} sequence discontinuity: seq_start {}, expected {low}..={high} from the previous record",
                record.seq_start
            ));
        }
        let Some(seq_end) = record.seq_start.checked_add(record.wire_txs.len() as u64) else {
            return Err(format!(
                "journal record {index} seq_start {} plus {} txs overflows the sequence space",
                record.seq_start,
                record.wire_txs.len()
            ));
        };
        next_seq_range = Some((record.seq_start, seq_end));
        expected_prev = record.record_hash;
    }
    Ok(())
}

/// Encode retained records in the journal file framing. For records
/// taken from an original journal this reproduces the exact suffix
/// bytes of that journal file.
pub fn encode_retained_journal(records: &[JournalRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        let payload = encode_record_payload(record);
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&payload);
        out.extend_from_slice(&record.record_hash);
    }
    out
}

/// Parse a retained journal, verifying lengths, bounds, every record
/// hash, and the `prev_hash` chain starting at `first_prev` (the
/// anchor's last-pruned hash, or genesis when nothing was pruned).
/// Empty bytes parse as zero records. Uses the shared `persist`
/// record parser, so framing and bounds cannot drift.
pub fn parse_retained_journal(
    bytes: &[u8],
    first_prev: [u8; 32],
) -> Result<Vec<JournalRecord>, String> {
    let prefix = parse_journal_prefix(bytes, first_prev);
    match prefix.error {
        None => Ok(prefix.records),
        Some(error) => Err(error),
    }
}

/// Read and verify a retained journal file chained to `anchor`.
/// File size is capped at [`MAX_JOURNAL_FILE_BYTES`] before reading.
pub fn read_retained_journal(
    path: &Path,
    anchor: &AnchorProof,
) -> Result<Vec<JournalRecord>, String> {
    read_retained_journal_with_limit(path, anchor, MAX_JOURNAL_FILE_BYTES)
}

/// [`read_retained_journal`] with a caller-chosen file-size cap,
/// enforced before allocation.
pub fn read_retained_journal_with_limit(
    path: &Path,
    anchor: &AnchorProof,
    max_bytes: u64,
) -> Result<Vec<JournalRecord>, String> {
    anchor.verify_integrity()?;
    let bytes = read_file_bounded(path, max_bytes, "retained journal")?;
    parse_retained_journal(&bytes, anchor.last_pruned_hash)
}

/// Read-only salvage inspection of a retained journal: the
/// hash-verified prefix chained to `anchor`, plus exactly what tail
/// bytes are unverified and why. Does not modify the file. See
/// [`crate::persist::salvage_journal`].
pub fn salvage_retained_journal(
    path: &Path,
    anchor: &AnchorProof,
) -> Result<JournalSalvage, String> {
    anchor.verify_integrity()?;
    let bytes = read_file_bounded(path, MAX_JOURNAL_FILE_BYTES, "retained journal")?;
    Ok(salvage_journal_bytes(&bytes, anchor.last_pruned_hash))
}

/// Explicit operator recovery for a torn retained-journal tail:
/// preserve the unverified tail at `<path>.torn`, then truncate to
/// the prefix verified against `anchor`. A retained journal that
/// already verifies is left byte-identical. This rolls back to the
/// last verified retained record; dropped batches must be re-driven.
pub fn truncate_retained_journal_to_valid(
    path: &Path,
    anchor: &AnchorProof,
) -> Result<JournalTruncation, String> {
    anchor.verify_integrity()?;
    truncate_journal_to_valid_from(path, anchor.last_pruned_hash)
}

/// Append one batch to a retained journal, continuing the hash chain
/// from its current head (or from the anchor when empty). The
/// existing journal is fully verified first, so appending never
/// extends corrupt history. The file must already exist (compaction
/// writes it, possibly empty); a missing file is an error rather
/// than silently starting over and losing retained history. As with
/// [`crate::persist::Journal::append_batch`], `expected_root` is the
/// caller's claim from executing the batch; it is checked on the
/// next replay/verification, not here. This form assumes every
/// transaction was accepted; a batch with rejections must use
/// [`append_retained_batch_with_next_seq`].
pub fn append_retained_batch(
    journal_path: &Path,
    anchor: &AnchorProof,
    seq_start: u64,
    wire_txs: &[Vec<u8>],
    expected_root: [u8; 32],
) -> Result<[u8; 32], String> {
    let next_seq_after = seq_start
        .checked_add(wire_txs.len() as u64)
        .ok_or_else(|| "retained journal seq_start overflow".to_string())?;
    append_retained_batch_with_next_seq(
        journal_path,
        anchor,
        seq_start,
        next_seq_after,
        wire_txs,
        expected_root,
    )
}

/// [`append_retained_batch`] with the exact next sequence number
/// after the batch (`pipeline.next_seq()`; only accepted
/// transactions consume sequence numbers, so it must lie in
/// `seq_start..=seq_start + wire_txs.len()`).
///
/// Sequence continuity: an empty retained journal must continue at
/// exactly `anchor.next_seq`; a non-empty one must continue in
/// `last.seq_start..=last.seq_start + last.wire_txs.len()`, because
/// the journal format does not record how many of the last batch
/// were accepted (replay checks the exact value). The verified
/// file's length, identity, and tail hash are rechecked immediately
/// before appending, so a concurrent writer or truncation between
/// verification and append is refused instead of chained onto.
pub fn append_retained_batch_with_next_seq(
    journal_path: &Path,
    anchor: &AnchorProof,
    seq_start: u64,
    next_seq_after: u64,
    wire_txs: &[Vec<u8>],
    expected_root: [u8; 32],
) -> Result<[u8; 32], String> {
    if wire_txs.is_empty() {
        return Err("retained journal batch is empty".to_string());
    }
    // Parity with Journal::append_batch_with_next_seq:
    // a saturating range check let seq_start == u64::MAX with
    // next_seq_after == u64::MAX append a record the parser must
    // refuse for sequence-space overflow, bricking the journal.
    let Some(seq_end) = seq_start.checked_add(wire_txs.len() as u64) else {
        return Err(format!(
            "retained journal seq_start {seq_start} plus {} txs overflows the sequence space",
            wire_txs.len()
        ));
    };
    if next_seq_after < seq_start || next_seq_after > seq_end {
        return Err(format!(
            "retained journal next_seq_after {next_seq_after} outside seq_start {seq_start}..={seq_end} (only accepted transactions consume sequence numbers)"
        ));
    }
    // Serialize cooperating appenders/truncators across the
    // verify-then-append sequence (see Journal::append_batch).
    let _lock = acquire_save_lock(journal_path).map_err(|e| {
        format!(
            "cannot lock retained journal {} for append: {e}",
            journal_path.display()
        )
    })?;
    // Verify through one handle and bind identity to
    // that handle (as Journal::open does). Reading by path and
    // stat'ing by path afterwards blessed a same-length
    // replacement swapped in between as the verified file, and
    // the append then extended history that was never verified.
    anchor.verify_integrity()?;
    let (journal_bytes, journal_file, verified_identity) =
        read_file_bounded_handle(journal_path, MAX_JOURNAL_FILE_BYTES, "retained journal")?;
    tighten_owner_only(&journal_file, journal_path).map_err(|e| {
        format!(
            "cannot secure retained journal {} permissions: {e}",
            journal_path.display()
        )
    })?;
    drop(journal_file);
    let records = parse_retained_journal(&journal_bytes, anchor.last_pruned_hash)?;
    // Idempotence: the stateless append cannot tell an exact
    // retry of the last batch from a new batch after rejections
    // by sequence alone (both lie in the last record's seq range),
    // so it appended a duplicate record that replay then refuses
    // -- a retry after a crash bricked the set. An exact duplicate
    // (seq_start + wire txs + expected root) now returns the
    // existing hash and writes nothing; the whole file was just
    // verified under the lock, so the record is proven present.
    if next_seq_after > seq_start
        && let Some(last) = records.last()
        && last.seq_start == seq_start
        && last.wire_txs == wire_txs
        && last.expected_root == expected_root
    {
        return Ok(last.record_hash);
    }
    let prev_hash = records
        .last()
        .map(|r| r.record_hash)
        .unwrap_or(anchor.last_pruned_hash);
    // Reader caps + sequence continuity on append.
    if records.len() >= crate::persist::MAX_JOURNAL_RECORDS {
        return Err("retained journal at record cap; compact before appending".to_string());
    }
    let (low, high) = match records.last() {
        Some(last) => (
            last.seq_start,
            last.seq_start.saturating_add(last.wire_txs.len() as u64),
        ),
        None => (anchor.next_seq, anchor.next_seq),
    };
    if seq_start < low || seq_start > high {
        return Err(format!(
            "retained journal sequence discontinuity: seq_start {seq_start}, expected {low}..={high}"
        ));
    }

    if wire_txs.len() as u64 > MAX_JOURNAL_TXS {
        return Err(format!(
            "journal batch has {} txs, exceeds max {MAX_JOURNAL_TXS}",
            wire_txs.len()
        ));
    }
    let mut payload_len: u64 = 80;
    for (i, tx) in wire_txs.iter().enumerate() {
        if tx.len() as u64 > MAX_JOURNAL_TX {
            return Err(format!(
                "journal tx {i} is {} bytes, exceeds max {MAX_JOURNAL_TX}",
                tx.len()
            ));
        }
        payload_len += 8 + tx.len() as u64;
    }
    if payload_len > MAX_RECORD_PAYLOAD {
        return Err(format!(
            "journal record payload {payload_len} bytes exceeds max {MAX_RECORD_PAYLOAD}"
        ));
    }

    let record = JournalRecord {
        seq_start,
        wire_txs: wire_txs.to_vec(),
        expected_root,
        prev_hash,
        record_hash: GENESIS_HASH, // placeholder, computed below
    };
    let payload = encode_record_payload(&record);
    // Identity of the verified file, rechecked before the append.
    let verified_len: u64 = records.iter().map(record_encoded_len).sum();
    if verified_len + 8 + payload.len() as u64 + 32 > MAX_JOURNAL_FILE_BYTES {
        return Err("retained journal would exceed max file bytes; compact first".to_string());
    }
    // One read+append handle for identity, permission,
    // and tail checks and the write itself (see
    // Journal::append_batch): two path lookups could verify the
    // tail on one inode and append to another.
    let mut file = open_no_follow_access(journal_path, true, true, true).map_err(|e| {
        format!(
            "cannot open retained journal {} for append: {e}",
            journal_path.display()
        )
    })?;
    match file.metadata() {
        Ok(m)
            if m.is_file() && m.len() == verified_len && file_identity(&m) == verified_identity => {
        }
        _ => {
            return Err(format!(
                "retained journal {} changed externally before append; refusing to append",
                journal_path.display()
            ));
        }
    }
    tighten_owner_only(&file, journal_path).map_err(|e| {
        format!(
            "cannot secure retained journal {} permissions: {e}",
            journal_path.display()
        )
    })?;
    if !records.is_empty() {
        use std::io::{Read as _, Seek, SeekFrom};
        let tail_ok = (|| -> io::Result<bool> {
            file.seek(SeekFrom::End(-32))?;
            let mut tail = [0u8; 32];
            file.read_exact(&mut tail)?;
            let m = file.metadata()?;
            Ok(tail == prev_hash
                && m.len() == verified_len
                && file_identity(&m) == verified_identity)
        })();
        if !matches!(tail_ok, Ok(true)) {
            return Err(format!(
                "retained journal {} tail changed externally (same-length replacement?); refusing to append",
                journal_path.display()
            ));
        }
    }
    // Path-identity proof before and after the write,
    // as `Journal::append_batch` does. Handle checks
    // alone let a path swap during the append send the synced
    // record to an orphan inode while reporting success -- the
    // record silently absent from the journal at the path.
    ensure_path_names_identity(
        journal_path,
        verified_identity,
        Some(verified_len),
        "retained journal",
    )
    .map_err(|e| format!("{e}; refusing to append"))?;
    let record_hash = hash_domain(JOURNAL_DOMAIN, &[&payload]);
    // One assembled write, as in Journal::append_batch.
    let mut record_bytes = Vec::with_capacity(8 + payload.len() + 32);
    record_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    record_bytes.extend_from_slice(&payload);
    record_bytes.extend_from_slice(&record_hash);
    let write = (|| -> io::Result<()> {
        file.write_all(&record_bytes)?;
        file.flush()?;
        file.sync_all()
    })();
    write.map_err(|e| {
        format!(
            "cannot append to retained journal {}: {e} (a torn tail may exist; see truncate_retained_journal_to_valid)",
            journal_path.display()
        )
    })?;
    // Post-write path proof (see pre-write check).
    ensure_path_names_identity(
        journal_path,
        verified_identity,
        Some(verified_len + record_bytes.len() as u64),
        "retained journal",
    )
    .map_err(|e| {
        format!("{e}; append not proven at the retained journal path, reopen to re-verify")
    })?;
    Ok(record_hash)
}

/// Stateful retained-journal handle. Verifies the whole
/// journal once at open, then each append is O(batch): cached tail
/// hash/length/identity/seq range, handle identity rechecked.
pub struct RetainedJournal {
    path: PathBuf,
    anchor_last_pruned: [u8; 32],
    anchor_next_seq: u64,
    prev_hash: [u8; 32],
    records: usize,
    expected_len: u64,
    expected_identity: (u64, u64),
    next_seq_range: (u64, u64),
    /// Last verified/appended record (exact-duplicate retry).
    last_record: Option<JournalRecord>,
    poisoned: bool,
}
impl RetainedJournal {
    pub fn open(path: &Path, anchor: &AnchorProof) -> Result<Self, String> {
        // Serialize verify against cooperating appenders, as in
        // Journal::open: a mid-append read would see a torn tail.
        let _lock = acquire_save_lock(path).map_err(|e| {
            format!(
                "cannot lock retained journal {} for open: {e}",
                path.display()
            )
        })?;
        // Verify through one handle and bind identity
        // to that handle, tightening permissions on it, exactly
        // as Journal::open does. Reading by path then stat'ing
        // by path blessed a same-length swap between the two as
        // the verified file, and a pre-existing group/other
        // accessible (or hard-linked) retained journal was
        // never secured or refused.
        anchor.verify_integrity()?;
        let (journal_bytes, journal_file, verified_identity) =
            read_file_bounded_handle(path, MAX_JOURNAL_FILE_BYTES, "retained journal")?;
        tighten_owner_only(&journal_file, path).map_err(|e| {
            format!(
                "cannot secure retained journal {} permissions: {e}",
                path.display()
            )
        })?;
        drop(journal_file);
        let records = parse_retained_journal(&journal_bytes, anchor.last_pruned_hash)?;
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat retained journal {}: {e}", path.display()))?;
        let expected_len: u64 = records.iter().map(record_encoded_len).sum();
        if !metadata.is_file()
            || metadata.len() != expected_len
            || file_identity(&metadata) != verified_identity
        {
            return Err(
                "retained journal changed during open (identity/length replaced); reopen to re-verify"
                    .to_string(),
            );
        }
        let next_seq_range = match records.last() {
            Some(last) => (
                last.seq_start,
                last.seq_start.saturating_add(last.wire_txs.len() as u64),
            ),
            None => (anchor.next_seq, anchor.next_seq),
        };
        Ok(Self {
            path: path.to_path_buf(),
            anchor_last_pruned: anchor.last_pruned_hash,
            anchor_next_seq: anchor.next_seq,
            prev_hash: records
                .last()
                .map(|r| r.record_hash)
                .unwrap_or(anchor.last_pruned_hash),
            records: records.len(),
            expected_len,
            expected_identity: verified_identity,
            next_seq_range,
            last_record: records.into_iter().last(),
            poisoned: false,
        })
    }
    pub fn record_count(&self) -> usize {
        self.records
    }
    pub fn last_hash(&self) -> [u8; 32] {
        self.prev_hash
    }
    /// True after a write error or detected external change;
    /// a poisoned handle refuses every further append.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }
    pub fn append_batch(
        &mut self,
        seq_start: u64,
        wire_txs: &[Vec<u8>],
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let next = seq_start
            .checked_add(wire_txs.len() as u64)
            .ok_or("seq_start overflow")?;
        self.append_batch_with_next_seq(seq_start, next, wire_txs, expected_root)
    }
    pub fn append_batch_with_next_seq(
        &mut self,
        seq_start: u64,
        next_seq_after: u64,
        wire_txs: &[Vec<u8>],
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], String> {
        if self.poisoned {
            return Err("retained journal handle poisoned; reopen".to_string());
        }
        if wire_txs.is_empty() {
            return Err("retained journal batch is empty".to_string());
        }
        if self.records >= crate::persist::MAX_JOURNAL_RECORDS {
            return Err("retained journal at record cap; compact".to_string());
        }
        // Same sequence-overflow refusal as the stateless
        // append above; saturating arithmetic appended a record
        // the parser must refuse, bricking the retained journal.
        let Some(seq_end) = seq_start.checked_add(wire_txs.len() as u64) else {
            return Err(
                "retained journal seq_start plus txs overflows the sequence space".to_string(),
            );
        };
        if next_seq_after < seq_start || next_seq_after > seq_end {
            return Err("next_seq_after outside seq_start range".to_string());
        }
        // Only when the batch consumed sequence numbers
        // (next_seq_after > seq_start) is an exact repeat
        // unambiguously a retry: an all-rejected batch leaves
        // next_seq == seq_start, and legitimately repeating it
        // (e.g. malformed-only batches) must append a new record.
        let is_exact_duplicate = next_seq_after > seq_start
            && self.last_record.as_ref().is_some_and(|last| {
                last.seq_start == seq_start
                    && last.wire_txs == wire_txs
                    && last.expected_root == expected_root
            });
        if !is_exact_duplicate
            && (seq_start < self.next_seq_range.0 || seq_start > self.next_seq_range.1)
        {
            return Err(format!(
                "retained journal sequence discontinuity: seq_start {seq_start}, expected {}..={}",
                self.next_seq_range.0, self.next_seq_range.1
            ));
        }
        if wire_txs.len() as u64 > MAX_JOURNAL_TXS {
            return Err("journal batch tx count exceeds max".to_string());
        }
        let mut payload_len: u64 = 80;
        for tx in wire_txs {
            if tx.len() as u64 > MAX_JOURNAL_TX {
                return Err("journal tx exceeds max bytes".to_string());
            }
            payload_len += 8 + tx.len() as u64;
        }
        if payload_len > MAX_RECORD_PAYLOAD {
            return Err("journal record payload exceeds max".to_string());
        }
        if self.expected_len + 8 + payload_len + 32 > MAX_JOURNAL_FILE_BYTES {
            return Err("retained journal would exceed max file bytes; compact".to_string());
        }
        // Serialize cooperating appenders/truncators across the
        // external-change check and the write.
        let _lock = match acquire_save_lock(&self.path) {
            Ok(lock) => lock,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("cannot lock retained journal for append: {e}"));
            }
        };
        let record = JournalRecord {
            seq_start,
            wire_txs: wire_txs.to_vec(),
            expected_root,
            prev_hash: self.prev_hash,
            record_hash: GENESIS_HASH,
        };
        let payload = encode_record_payload(&record);
        let record_hash = hash_domain(JOURNAL_DOMAIN, &[&payload]);
        // Parity with Journal::append_batch, which this
        // handle lacked: one read+append handle, owner-only
        // tightening + hard-link refusal on that handle, and a
        // tail-hash check through it. Previously a same-length
        // in-place tail replacement (or an external chmod /
        // hard-link plant) between open and append was chained
        // onto undetected, in three fragment writes.
        let mut file = open_no_follow_access(&self.path, true, true, true).map_err(|e| {
            self.poisoned = true;
            format!("cannot open retained journal: {e}")
        })?;
        match file.metadata() {
            Ok(m)
                if m.is_file()
                    && m.len() == self.expected_len
                    && file_identity(&m) == self.expected_identity => {}
            _ => {
                self.poisoned = true;
                return Err("retained journal changed externally; handle poisoned".to_string());
            }
        }
        // Exact-duplicate retry returns the existing hash
        // once the file identity/length proof above passes.
        if is_exact_duplicate {
            return Ok(self.prev_hash);
        }
        if let Err(e) = tighten_owner_only(&file, &self.path) {
            self.poisoned = true;
            return Err(format!(
                "cannot secure retained journal permissions: {e}; handle poisoned"
            ));
        }
        if self.records > 0 {
            use std::io::{Read as _, Seek, SeekFrom};
            let tail_ok = (|| -> io::Result<bool> {
                file.seek(SeekFrom::End(-32))?;
                let mut tail = [0u8; 32];
                file.read_exact(&mut tail)?;
                let m = file.metadata()?;
                Ok(tail == self.prev_hash
                    && m.len() == self.expected_len
                    && file_identity(&m) == self.expected_identity)
            })();
            if !matches!(tail_ok, Ok(true)) {
                self.poisoned = true;
                return Err(
                    "retained journal tail changed externally (same-length replacement?); handle poisoned, reopen to re-verify"
                        .to_string(),
                );
            }
        }
        // Path-identity proof before and after the
        // write, as `Journal::append_batch` got in; a
        // path swap during the append must not report success
        // (and advance this handle's chain state) for a record
        // absent at the journal path.
        if let Err(e) = ensure_path_names_identity(
            &self.path,
            self.expected_identity,
            Some(self.expected_len),
            "retained journal",
        ) {
            self.poisoned = true;
            return Err(format!("{e}; handle poisoned, reopen to re-verify"));
        }
        let mut record_bytes = Vec::with_capacity(8 + payload.len() + 32);
        record_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        record_bytes.extend_from_slice(&payload);
        record_bytes.extend_from_slice(&record_hash);
        let write = (|| -> io::Result<()> {
            file.write_all(&record_bytes)?;
            file.flush()?;
            file.sync_all()
        })();
        if let Err(e) = write {
            self.poisoned = true;
            return Err(format!("cannot append retained journal: {e}"));
        }
        // Post-write path proof: only advance this
        // handle's chain state once the synced record is proven
        // to be at the journal path.
        let new_len = self.expected_len + record_bytes.len() as u64;
        if let Err(e) = ensure_path_names_identity(
            &self.path,
            self.expected_identity,
            Some(new_len),
            "retained journal",
        ) {
            self.poisoned = true;
            return Err(format!(
                "{e}; append not proven at the retained journal path, handle poisoned, reopen to re-verify"
            ));
        }
        self.expected_len = new_len;
        self.last_record = Some(JournalRecord {
            seq_start,
            wire_txs: wire_txs.to_vec(),
            expected_root,
            prev_hash: self.prev_hash,
            record_hash,
        });
        self.prev_hash = record_hash;
        self.records += 1;
        self.next_seq_range = (next_seq_after, next_seq_after);
        let _ = (self.anchor_last_pruned, self.anchor_next_seq);
        Ok(record_hash)
    }
}

/// Summary of one compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionReport {
    /// Records present before compaction.
    pub records_before: usize,
    /// Records folded into the snapshot by this compaction.
    pub folded: usize,
    /// Records retained after compaction.
    pub retained: usize,
    /// Cumulative pruned count after compaction (the anchor value).
    pub pruned_total: u64,
    /// Encoded journal bytes before compaction.
    pub journal_bytes_before: u64,
    /// Encoded journal bytes retained after compaction.
    pub journal_bytes_retained: u64,
    /// Final state root before compaction.
    pub root_before: [u8; 32],
    /// Final state root after compaction (verified equal).
    pub root_after: [u8; 32],
}

/// Result of [`compact`]: the folded snapshot, its anchor, and the
/// retained journal suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compacted {
    pub snapshot: Snapshot,
    pub anchor: AnchorProof,
    pub retained: Vec<JournalRecord>,
    pub report: CompactionReport,
}

/// Check the anchor binds `snapshot` and `retained` (integrity,
/// root, `next_seq`, chain link and record hashes), without replay.
pub fn verify_anchor_binding(
    snapshot: &Snapshot,
    anchor: &AnchorProof,
    retained: &[JournalRecord],
) -> Result<(), String> {
    anchor.verify_integrity()?;
    let root = snapshot.state_root();
    if anchor.folded_root != root {
        return Err(format!(
            "anchor folded_root {} does not match snapshot state root {}",
            to_hex(&anchor.folded_root),
            to_hex(&root)
        ));
    }
    if anchor.next_seq != snapshot.next_seq {
        return Err(format!(
            "anchor next_seq {} does not match snapshot next_seq {}",
            anchor.next_seq, snapshot.next_seq
        ));
    }
    // Seen set + full snapshot are bound; legacy unbound
    // anchors (zero hashes) never bind.
    if anchor.seen_hash == [0; 32] || anchor.snapshot_hash == [0; 32] {
        return Err(
            "anchor does not bind seen-set/snapshot hash (legacy v1 anchor); re-compact to bind"
                .to_string(),
        );
    }
    if anchor.seen_hash != snapshot_seen_hash(snapshot) {
        return Err("anchor seen_hash does not match snapshot seen set".to_string());
    }
    if anchor.snapshot_hash != snapshot_full_hash(snapshot) {
        return Err("anchor snapshot_hash does not match snapshot".to_string());
    }
    // The retained suffix must continue the folded
    // snapshot exactly. Without this, a hash-chained suffix
    // starting past (missing batch) or behind (already-folded
    // batch) the snapshot's `next_seq` bound cleanly here and in
    // `load_compacted`, and only a later replay refused it.
    if let Some(first) = retained.first()
        && first.seq_start != anchor.next_seq
    {
        return Err(format!(
            "retained journal first record seq_start {} does not continue anchor/snapshot next_seq {} (snapshot/journal mismatch or missing batch)",
            first.seq_start, anchor.next_seq
        ));
    }
    verify_chain(retained, anchor.last_pruned_hash)
}

/// Compact `records` on top of `base`: fold the prefix the retention
/// policy does not keep into a new snapshot, prune it, and anchor the
/// retained suffix to the last pruned record.
///
/// `prior_anchor` is `Some` when `base`/`records` are already a
/// compacted set (re-compaction); it must bind `base`, and the new
/// anchor's pruned count accumulates. `None` means `records` chain
/// from genesis. The input chain is verified, the folded prefix and
/// retained suffix are both replayed (every recorded root checked),
/// and the result is refused unless the final root is unchanged.
/// Cost is one replay of every record, split at the fold point.
pub fn compact(
    base: Snapshot,
    records: &[JournalRecord],
    prior_anchor: Option<&AnchorProof>,
    policy: &RetentionPolicy,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<Compacted, String> {
    let (pruned_before, first_prev) = match prior_anchor {
        Some(anchor) => {
            // Full binding (integrity, root, next_seq, seen-set
            // and snapshot hashes, retained chain) in one place,
            // so re-compaction can never accept a weaker prior
            // anchor than verify_compacted would.
            verify_anchor_binding(&base, anchor, records)?;
            (anchor.pruned_count, anchor.last_pruned_hash)
        }
        None => {
            verify_chain(records, GENESIS_HASH)?;
            (0, GENESIS_HASH)
        }
    };

    let keep = retained_count(records, policy);
    let fold = records.len() - keep;
    let root_before = records
        .last()
        .map(|r| r.expected_root)
        .unwrap_or_else(|| base.state_root());

    // Fold: replay the prefix onto the base snapshot. Replay checks
    // every batch root, so a corrupt or mismatched journal fails here
    // rather than being folded into trusted state.
    let (folded_pipeline, fold_report) =
        replay(base, &records[..fold], lookup_tables.clone(), workers)?;
    let folded_snapshot = snapshot_of(&folded_pipeline);
    let expected_folded_root = if fold > 0 {
        records[fold - 1].expected_root
    } else {
        fold_report.final_root
    };
    if folded_snapshot.state_root() != expected_folded_root {
        return Err(format!(
            "compaction folded root mismatch: expected {}, got {}",
            to_hex(&expected_folded_root),
            to_hex(&folded_snapshot.state_root())
        ));
    }

    // Verify: replaying the retained suffix on the folded snapshot
    // must land on exactly the pre-compaction final root.
    let retained: Vec<JournalRecord> = records[fold..].to_vec();
    let (_, retained_report) = replay(folded_snapshot.clone(), &retained, lookup_tables, workers)?;
    let root_after = retained_report.final_root;
    if root_after != root_before {
        return Err(format!(
            "compaction root mismatch: before {}, after {} (refusing to prune)",
            to_hex(&root_before),
            to_hex(&root_after)
        ));
    }

    let last_pruned_hash = if fold > 0 {
        records[fold - 1].record_hash
    } else {
        first_prev
    };
    let pruned_total = pruned_before
        .checked_add(fold as u64)
        .ok_or_else(|| "pruned_count overflow".to_string())?;
    let anchor = AnchorProof::bound_to(pruned_total, last_pruned_hash, &folded_snapshot);
    verify_anchor_binding(&folded_snapshot, &anchor, &retained)?;

    let journal_bytes_before = records.iter().map(record_encoded_len).sum();
    let journal_bytes_retained = retained.iter().map(record_encoded_len).sum();
    Ok(Compacted {
        snapshot: folded_snapshot,
        anchor,
        retained,
        report: CompactionReport {
            records_before: records.len(),
            folded: fold,
            retained: keep,
            pruned_total,
            journal_bytes_before,
            journal_bytes_retained,
            root_before,
            root_after,
        },
    })
}

/// Summary of a successful compacted-set verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyReport {
    /// Cumulative pruned records recorded in the anchor.
    pub pruned_count: u64,
    /// Retained records verified and replayed.
    pub retained_records: usize,
    /// State root of the folded snapshot (before retained replay).
    pub folded_root: [u8; 32],
    /// Final state root after replaying the retained suffix.
    pub final_root: [u8; 32],
    /// Hash-chain head: last retained record hash, or the anchor's
    /// last-pruned hash when nothing is retained. Compare against a
    /// trusted external record to detect rollback (see module docs).
    pub head_hash: [u8; 32],
    /// Next sequence number after replaying the retained suffix
    /// (the folded snapshot's `next_seq` when nothing is retained).
    pub final_next_seq: u64,
}

impl VerifyReport {
    /// Total journal records this set accounts for since genesis
    /// (pruned + retained): the progress dimension recovery and
    /// manifest rollback checks compare.
    pub fn total_records(&self) -> u64 {
        self.pruned_count
            .saturating_add(self.retained_records as u64)
    }
}

/// Fully verify a compacted set: anchor integrity and binding, the
/// retained hash chain from the anchor, and replay of the retained
/// suffix reproducing every recorded root.
pub fn verify_compacted(
    snapshot: &Snapshot,
    anchor: &AnchorProof,
    retained: &[JournalRecord],
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<VerifyReport, String> {
    verify_anchor_binding(snapshot, anchor, retained)?;
    let folded_root = snapshot.state_root();
    let (pipeline, report) = replay(snapshot.clone(), retained, lookup_tables, workers)?;
    Ok(VerifyReport {
        pruned_count: anchor.pruned_count,
        retained_records: retained.len(),
        folded_root,
        final_root: report.final_root,
        head_hash: retained
            .last()
            .map(|r| r.record_hash)
            .unwrap_or(anchor.last_pruned_hash),
        final_next_seq: pipeline.next_seq(),
    })
}

// ---------------------------------------------------------------------------
// Authenticated compaction manifest (signed anchor + retained head)
// ---------------------------------------------------------------------------

/// Compaction-manifest canonical-encoding magic + version tag.
const COMPACTION_MANIFEST_MAGIC: &[u8; 8] = b"SHCCMAN1";
/// Signed compaction-manifest envelope magic + version tag.
const SIGNED_COMPACTION_MANIFEST_MAGIC: &[u8; 8] = b"SHCSIGM1";
/// Exact encoded size of a [`SignedCompactionManifest`] envelope.
pub const SIGNED_COMPACTION_MANIFEST_BYTES: u64 = 8 + (8 + 32 * 9 + 8 * 4) + 32 + 64;

/// One authenticated compaction manifest: the operator signer's
/// attestation binding a compacted set to a genesis and to the
/// previous manifest (hash chain). It binds everything the unkeyed
/// anchor cannot authenticate: the full anchor (pruned count/head,
/// folded root/next_seq, seen/snapshot hashes, proof hash), the
/// retained record count and hash-chain head, and the replayed
/// final root/next_seq. Authentication comes from the signature
/// over [`CompactionManifest::canonical_bytes`], never the hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionManifest {
    pub genesis_hash: [u8; 32],
    pub anchor: AnchorProof,
    pub retained_records: u64,
    /// Last retained record hash, or the anchor's last-pruned hash
    /// when nothing is retained.
    pub retained_head: [u8; 32],
    /// State root after replaying the retained suffix.
    pub final_root: [u8; 32],
    /// Next sequence number after replaying the retained suffix.
    pub final_next_seq: u64,
    /// Hash of the previous manifest in the chain
    /// ([`GENESIS_HASH`] for the first).
    pub prev_manifest_hash: [u8; 32],
}

impl CompactionManifest {
    pub fn validate(&self) -> Result<(), String> {
        self.anchor.verify_integrity()?;
        if self.genesis_hash == [0; 32] {
            return Err("compaction manifest genesis hash is zero".to_string());
        }
        if self.anchor.seen_hash == [0; 32] || self.anchor.snapshot_hash == [0; 32] {
            return Err(
                "compaction manifest anchor does not bind seen-set/snapshot hash (legacy anchor)"
                    .to_string(),
            );
        }
        if self.retained_records == 0 && self.retained_head != self.anchor.last_pruned_hash {
            return Err(
                "compaction manifest retained head must equal anchor head when nothing is retained"
                    .to_string(),
            );
        }
        if self.retained_records > 0 && self.retained_head == self.anchor.last_pruned_hash {
            return Err(
                "compaction manifest retained head equals anchor head but records are retained"
                    .to_string(),
            );
        }
        if self.final_next_seq < self.anchor.next_seq {
            return Err("compaction manifest final_next_seq is behind anchor next_seq".to_string());
        }
        if self.retained_records > crate::persist::MAX_JOURNAL_RECORDS as u64 {
            return Err(format!(
                "compaction manifest retained_records {} exceeds journal cap {}",
                self.retained_records,
                crate::persist::MAX_JOURNAL_RECORDS
            ));
        }
        if self.retained_records > 0 && self.retained_head == [0; 32] {
            return Err("compaction manifest retained head is zero".to_string());
        }
        if self.final_root == [0; 32] || self.anchor.folded_root == [0; 32] {
            return Err("compaction manifest has a zero folded/final root".to_string());
        }
        Ok(())
    }

    /// Total journal records accounted for since genesis.
    pub fn total_records(&self) -> u64 {
        self.anchor
            .pruned_count
            .saturating_add(self.retained_records)
    }

    /// Canonical fixed-layout bytes the signer signs. Every field
    /// is bound; changing any field breaks the signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 * 9 + 8 * 4);
        out.extend_from_slice(COMPACTION_MANIFEST_MAGIC);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.anchor.pruned_count.to_le_bytes());
        out.extend_from_slice(&self.anchor.last_pruned_hash);
        out.extend_from_slice(&self.anchor.folded_root);
        out.extend_from_slice(&self.anchor.next_seq.to_le_bytes());
        out.extend_from_slice(&self.anchor.seen_hash);
        out.extend_from_slice(&self.anchor.snapshot_hash);
        out.extend_from_slice(&self.anchor.proof_hash);
        out.extend_from_slice(&self.retained_records.to_le_bytes());
        out.extend_from_slice(&self.retained_head);
        out.extend_from_slice(&self.final_root);
        out.extend_from_slice(&self.final_next_seq.to_le_bytes());
        out.extend_from_slice(&self.prev_manifest_hash);
        out
    }

    /// Chain identity: the next manifest's `prev_manifest_hash`
    /// must equal this.
    pub fn manifest_hash(&self) -> [u8; 32] {
        hash_domain(
            b"shc/compaction-manifest-hash/v1",
            &[&self.canonical_bytes()],
        )
    }
}

/// Build the manifest binding a compacted set, after fully
/// verifying it (anchor binding + retained replay). A set that does
/// not verify has no manifest.
pub fn compaction_manifest_of(
    snapshot: &Snapshot,
    anchor: &AnchorProof,
    retained: &[JournalRecord],
    genesis_hash: [u8; 32],
    prev_manifest_hash: [u8; 32],
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<CompactionManifest, String> {
    let verify = verify_compacted(snapshot, anchor, retained, lookup_tables, workers)?;
    let manifest = CompactionManifest {
        genesis_hash,
        anchor: *anchor,
        retained_records: retained.len() as u64,
        retained_head: verify.head_hash,
        final_root: verify.final_root,
        final_next_seq: verify.final_next_seq,
        prev_manifest_hash,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// A compaction manifest plus its signer and Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedCompactionManifest {
    pub manifest: CompactionManifest,
    pub signer: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedCompactionManifest {
    /// Fixed-size canonical envelope encoding.
    pub fn encode(&self) -> Vec<u8> {
        let canonical = self.manifest.canonical_bytes();
        let mut out = Vec::with_capacity(SIGNED_COMPACTION_MANIFEST_BYTES as usize);
        out.extend_from_slice(SIGNED_COMPACTION_MANIFEST_MAGIC);
        out.extend_from_slice(&canonical);
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse exactly one envelope; truncation/trailing bytes and
    /// invalid manifest fields are refused. Parsing never implies
    /// trust: verify against a [`PinnedSigner`] next.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 != SIGNED_COMPACTION_MANIFEST_BYTES {
            return Err(format!(
                "signed compaction manifest must be exactly {SIGNED_COMPACTION_MANIFEST_BYTES} bytes, got {} (truncated or trailing bytes)",
                bytes.len()
            ));
        }
        if &bytes[..8] != SIGNED_COMPACTION_MANIFEST_MAGIC {
            return Err("bad signed compaction manifest magic".to_string());
        }
        let canonical = &bytes[8..8 + 8 + 32 * 9 + 8 * 4];
        if &canonical[..8] != COMPACTION_MANIFEST_MAGIC {
            return Err("bad compaction manifest magic".to_string());
        }
        fn take32(canonical: &[u8], pos: &mut usize) -> [u8; 32] {
            let value: [u8; 32] = canonical[*pos..*pos + 32]
                .try_into()
                .expect("32-byte slice");
            *pos += 32;
            value
        }
        fn take64(canonical: &[u8], pos: &mut usize) -> u64 {
            let value =
                u64::from_le_bytes(canonical[*pos..*pos + 8].try_into().expect("8-byte slice"));
            *pos += 8;
            value
        }
        let mut pos = 8usize;
        let genesis_hash = take32(canonical, &mut pos);
        let pruned_count = take64(canonical, &mut pos);
        let last_pruned_hash = take32(canonical, &mut pos);
        let folded_root = take32(canonical, &mut pos);
        let next_seq = take64(canonical, &mut pos);
        let seen_hash = take32(canonical, &mut pos);
        let snapshot_hash = take32(canonical, &mut pos);
        let proof_hash = take32(canonical, &mut pos);
        let retained_records = take64(canonical, &mut pos);
        let retained_head = take32(canonical, &mut pos);
        let final_root = take32(canonical, &mut pos);
        let final_next_seq = take64(canonical, &mut pos);
        let prev_manifest_hash = take32(canonical, &mut pos);
        debug_assert_eq!(pos, canonical.len());
        let manifest = CompactionManifest {
            genesis_hash,
            anchor: AnchorProof {
                pruned_count,
                last_pruned_hash,
                folded_root,
                next_seq,
                seen_hash,
                snapshot_hash,
                proof_hash,
            },
            retained_records,
            retained_head,
            final_root,
            final_next_seq,
            prev_manifest_hash,
        };
        manifest.validate()?;
        let signer_offset = 8 + canonical.len();
        let signer: [u8; 32] = bytes[signer_offset..signer_offset + 32]
            .try_into()
            .expect("32-byte slice");
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[signer_offset + 32..]);
        Ok(Self {
            manifest,
            signer,
            signature,
        })
    }
}

/// Sign a compaction manifest with the operator seed. The seed is
/// secret material held outside the data directory; handling,
/// storing, and zeroizing it is entirely the caller's responsibility.
pub fn sign_compaction_manifest(
    seed: &[u8; 32],
    manifest: CompactionManifest,
) -> Result<SignedCompactionManifest, String> {
    manifest.validate()?;
    if is_weak_seed(seed) {
        return Err(
            "refusing to sign compaction manifest with a weak/publicly-known-pattern seed"
                .to_string(),
        );
    }
    let (signature, signer) = sign_message(seed, &manifest.canonical_bytes());
    Ok(SignedCompactionManifest {
        manifest,
        signer,
        signature,
    })
}

/// Authenticate one signed manifest against the pinned signer:
/// signer must be the pinned key exactly, then the signature must
/// strictly verify over the canonical bytes.
pub fn verify_signed_compaction_manifest(
    trust: &PinnedSigner,
    signed: &SignedCompactionManifest,
) -> Result<CompactionManifest, String> {
    signed.manifest.validate()?;
    if signed.signer != trust.pubkey() {
        return Err(format!(
            "compaction manifest signer {} is not the pinned signer {}",
            to_hex(&signed.signer),
            to_hex(&trust.pubkey())
        ));
    }
    if !verify_signature(
        &signed.signer,
        &signed.signature,
        &signed.manifest.canonical_bytes(),
    ) {
        return Err(
            "compaction manifest signature does not verify under pinned signer".to_string(),
        );
    }
    Ok(signed.manifest)
}

/// Authenticate a compacted set against a signed manifest: the
/// manifest must verify under the pinned signer, genesis and
/// ancestry must match the operator's pins (never values taken from
/// the manifest itself), an optional high-water manifest must not
/// be rolled back, and every bound field must match this exact set
/// after full replay verification. A forged/substituted snapshot,
/// journal, or anchor fails here even though its unkeyed hashes
/// are self-consistent.
#[allow(clippy::too_many_arguments)]
pub fn verify_compacted_against_manifest(
    trust: &PinnedSigner,
    signed: &SignedCompactionManifest,
    snapshot: &Snapshot,
    anchor: &AnchorProof,
    retained: &[JournalRecord],
    expected_genesis_hash: [u8; 32],
    expected_prev_manifest_hash: Option<[u8; 32]>,
    high_water: Option<&CompactionManifest>,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<VerifyReport, String> {
    if expected_genesis_hash == [0; 32] {
        return Err("expected genesis hash must be non-zero (operator pin)".to_string());
    }
    let manifest = verify_signed_compaction_manifest(trust, signed)?;
    if manifest.genesis_hash != expected_genesis_hash {
        return Err(format!(
            "compaction manifest genesis {} does not match operator-pinned genesis {}",
            to_hex(&manifest.genesis_hash),
            to_hex(&expected_genesis_hash)
        ));
    }
    if let Some(expected_prev) = expected_prev_manifest_hash
        && manifest.prev_manifest_hash != expected_prev
    {
        return Err(
            "compaction manifest prev hash does not match operator-pinned ancestry".to_string(),
        );
    }
    if let Some(high_water) = high_water {
        check_compaction_manifest_not_rolled_back(high_water, &manifest)?;
        // Progress comparison alone accepts a
        // higher-progress fork branch that never descends from
        // the high-water manifest. Without an operator-pinned
        // prev hash (the multi-step ancestry proof), require
        // the candidate to be the high-water itself or its
        // direct successor; multi-step descent must supply the
        // pin or verify the full chain.
        if expected_prev_manifest_hash.is_none()
            && manifest != *high_water
            && manifest.prev_manifest_hash != high_water.manifest_hash()
        {
            return Err(
                "compaction manifest does not descend from high-water (prev hash link missing); pin the expected prev hash or supply the full chain"
                    .to_string(),
            );
        }
    }
    let verify = verify_compacted(snapshot, anchor, retained, lookup_tables, workers)?;
    let mut differing = Vec::new();
    if manifest.anchor != *anchor {
        differing.push("anchor");
    }
    if manifest.retained_records != retained.len() as u64 {
        differing.push("retained_records");
    }
    if manifest.retained_head != verify.head_hash {
        differing.push("retained_head");
    }
    if manifest.final_root != verify.final_root {
        differing.push("final_root");
    }
    if manifest.final_next_seq != verify.final_next_seq {
        differing.push("final_next_seq");
    }
    if !differing.is_empty() {
        return Err(format!(
            "compacted set does not match signed compaction manifest (differing: {})",
            differing.join(", ")
        ));
    }
    Ok(verify)
}

/// Rollback gate: `candidate` must not be older than the operator's
/// high-water manifest (kept outside the data directory). Progress
/// is total records and final_next_seq; equal progress must be the
/// identical manifest or its direct compaction successor (same
/// total/next_seq/root/head, more records pruned, prev-linked to
/// the high-water) — anything else at equal progress is a fork.
pub fn check_compaction_manifest_not_rolled_back(
    high_water: &CompactionManifest,
    candidate: &CompactionManifest,
) -> Result<(), String> {
    high_water.validate()?;
    candidate.validate()?;
    if candidate.genesis_hash != high_water.genesis_hash {
        return Err(
            "candidate compaction manifest genesis does not match high-water genesis".to_string(),
        );
    }
    if candidate.total_records() < high_water.total_records()
        || candidate.final_next_seq < high_water.final_next_seq
    {
        return Err(format!(
            "compaction manifest rollback refused: candidate (total_records {}, final_next_seq {}) is behind high-water (total_records {}, final_next_seq {})",
            candidate.total_records(),
            candidate.final_next_seq,
            high_water.total_records(),
            high_water.final_next_seq
        ));
    }
    if candidate.total_records() == high_water.total_records()
        && candidate.final_next_seq == high_water.final_next_seq
        && candidate != high_water
    {
        let direct_compaction_successor = candidate.prev_manifest_hash
            == high_water.manifest_hash()
            && candidate.anchor.pruned_count >= high_water.anchor.pruned_count
            && candidate.final_root == high_water.final_root
            && candidate.retained_head == high_water.retained_head;
        if !direct_compaction_successor {
            return Err(
                "compaction manifest fork refused: same total_records/final_next_seq as high-water, different manifest (not its direct compaction successor)"
                    .to_string(),
            );
        }
    }
    // No ancestry-link exemption. A prev-linked
    // candidate at the same `final_next_seq` with a different
    // `final_root` is a signed fork branch descending from the
    // high-water manifest, not compaction progress (the direct
    // compaction successor above keeps the identical root).
    // The checkpoint chain refuses the same shape
    // unconditionally; exempting prev-linked manifests let the
    // fork pass both this gate and the manifest chain, which
    // prev-links every step by construction.
    if candidate.final_next_seq == high_water.final_next_seq
        && candidate.final_root != high_water.final_root
    {
        return Err(
            "compaction manifest fork refused: same final_next_seq as high-water, different final root"
                .to_string(),
        );
    }
    Ok(())
}

/// Verify a manifest hash chain and return its tip: every manifest
/// authenticated by the pinned signer, one genesis, first prev is
/// genesis, each later prev links to the previous manifest hash,
/// and progress (total records, final_next_seq, pruned count)
/// never goes backwards. Dropping, reordering, or splicing
/// manifests breaks a link.
pub fn verify_compaction_manifest_chain(
    trust: &PinnedSigner,
    chain: &[SignedCompactionManifest],
) -> Result<CompactionManifest, String> {
    if chain.is_empty() {
        return Err("compaction manifest chain is empty".to_string());
    }
    if chain.len() > crate::persist::MAX_CHECKPOINT_CHAIN {
        return Err(format!(
            "compaction manifest chain length {} exceeds max {}",
            chain.len(),
            crate::persist::MAX_CHECKPOINT_CHAIN
        ));
    }
    let mut previous: Option<CompactionManifest> = None;
    for (index, signed) in chain.iter().enumerate() {
        let manifest = verify_signed_compaction_manifest(trust, signed)
            .map_err(|e| format!("compaction manifest {index}: {e}"))?;
        match previous {
            None => {
                if manifest.prev_manifest_hash != GENESIS_HASH {
                    return Err(
                        "first compaction manifest prev hash is not genesis (truncated chain?)"
                            .to_string(),
                    );
                }
            }
            Some(prev) => {
                if manifest.genesis_hash != prev.genesis_hash {
                    return Err(format!(
                        "compaction manifest {index}: genesis changed mid-chain"
                    ));
                }
                if manifest.prev_manifest_hash != prev.manifest_hash() {
                    return Err(format!(
                        "compaction manifest {index}: hash-chain link broken (dropped, reordered, or spliced manifest)"
                    ));
                }
                if manifest.total_records() < prev.total_records()
                    || manifest.final_next_seq < prev.final_next_seq
                    || manifest.anchor.pruned_count < prev.anchor.pruned_count
                {
                    return Err(format!(
                        "compaction manifest {index}: progress went backwards (total_records {}->{}, final_next_seq {}->{}, pruned_count {}->{})",
                        prev.total_records(),
                        manifest.total_records(),
                        prev.final_next_seq,
                        manifest.final_next_seq,
                        prev.anchor.pruned_count,
                        manifest.anchor.pruned_count
                    ));
                }
                check_compaction_manifest_not_rolled_back(&prev, &manifest)
                    .map_err(|e| format!("compaction manifest {index}: {e}"))?;
            }
        }
        previous = Some(manifest);
    }
    Ok(previous.expect("non-empty chain"))
}

/// Save a signed compaction manifest without destroying the last
/// valid one: it must authenticate under the pinned signer and not
/// roll back the manifest already at `path` (when that one also
/// authenticates), the replaced manifest is preserved at
/// `<path>.prev`, then temp + sync + rename. Keep the high-water
/// copy outside the data directory; this file alone is not a
/// rollback proof.
pub fn save_signed_compaction_manifest(
    path: &Path,
    trust: &PinnedSigner,
    signed: &SignedCompactionManifest,
) -> Result<(), String> {
    // Same check-then-write serialization as save_snapshot /
    // save_anchor: without it two concurrent saves could both
    // pass the rollback check against the same existing manifest
    // and the older one could win the final rename.
    // Also the full save_snapshot discipline this lacked:
    // a previous-generation floor (deleting the primary or
    // swapping primary/.prev admitted an older/forked manifest
    // and then overwrote the newer authenticated .prev),
    // NotFound-only absence (other stat errors overwrote an
    // unvalidated primary), and unchanged re-checks before each
    // rename against a non-cooperating writer.
    let _lock = acquire_save_lock(path).map_err(|e| e.to_string())?;
    let manifest = verify_signed_compaction_manifest(trust, signed)?;
    let bytes = signed.encode();
    if SignedCompactionManifest::decode(&bytes)? != *signed {
        return Err(
            "refusing to save compaction manifest: encoded manifest would not load".to_string(),
        );
    }
    let previous = previous_generation_path(path);
    enum PrevState {
        Absent,
        Fingerprint(([u8; 32], u64), Box<Option<CompactionManifest>>),
        Unreadable,
    }
    // Only an authenticated previous generation is a floor;
    // corrupt/unauthenticated bytes carry no evidence.
    let prev_state = match std::fs::symlink_metadata(&previous) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => PrevState::Absent,
        Err(_) => PrevState::Unreadable,
        Ok(_) => match read_file_bounded(
            &previous,
            SIGNED_COMPACTION_MANIFEST_BYTES,
            "compaction manifest",
        ) {
            Ok(prev_bytes) => {
                let prev_manifest =
                    SignedCompactionManifest::decode(&prev_bytes)
                        .ok()
                        .and_then(|prev_signed| {
                            verify_signed_compaction_manifest(trust, &prev_signed).ok()
                        });
                PrevState::Fingerprint(file_fingerprint(&prev_bytes), Box::new(prev_manifest))
            }
            Err(_) => PrevState::Unreadable,
        },
    };
    if let PrevState::Fingerprint(_, prev_box) = &prev_state
        && let Some(prev_manifest) = prev_box.as_ref()
    {
        check_compaction_manifest_not_rolled_back(prev_manifest, &manifest).map_err(|e| {
            format!(
                "refusing to save compaction manifest {}: candidate rolls back or forks the previous generation ({e}); move the previous generation aside explicitly to force",
                path.display()
            )
        })?;
    }
    let ensure_prev_unchanged = |prev_state: &PrevState| -> Result<(), String> {
        match prev_state {
            PrevState::Absent => ensure_file_unchanged_fingerprint(
                &previous,
                None,
                SIGNED_COMPACTION_MANIFEST_BYTES,
                "previous compaction manifest",
            )
            .map_err(|e| e.to_string()),
            PrevState::Fingerprint(fingerprint, _) => ensure_file_unchanged_fingerprint(
                &previous,
                Some(*fingerprint),
                SIGNED_COMPACTION_MANIFEST_BYTES,
                "previous compaction manifest",
            )
            .map_err(|e| e.to_string()),
            PrevState::Unreadable => {
                let now_loadable = read_file_bounded(
                    &previous,
                    SIGNED_COMPACTION_MANIFEST_BYTES,
                    "compaction manifest",
                )
                .is_ok_and(|b| {
                    SignedCompactionManifest::decode(&b).is_ok_and(|prev_signed| {
                        verify_signed_compaction_manifest(trust, &prev_signed).is_ok()
                    })
                });
                if now_loadable {
                    Err(format!(
                        "previous compaction manifest {} became authenticated during save; refusing to overwrite it",
                        previous.display()
                    ))
                } else {
                    Ok(())
                }
            }
        }
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(
                path,
                None,
                SIGNED_COMPACTION_MANIFEST_BYTES,
                "compaction manifest",
            )
            .map_err(|e| e.to_string())?;
            atomic_write(path, &bytes)
        }
        Err(e) => Err(format!(
            "refusing to save compaction manifest {}: cannot stat existing primary ({e}); previous generation preserved",
            path.display()
        )),
        Ok(_) => {
            // Only authenticated existing bytes may become.prev;
            // corrupt/unauthenticated primary fails closed, .prev preserved.
            let existing = read_file_bounded(path, SIGNED_COMPACTION_MANIFEST_BYTES, "compaction manifest")
                .map_err(|e| format!("refusing to save compaction manifest {}: existing cannot be validated ({e}); previous generation preserved", path.display()))?;
            let existing_signed = SignedCompactionManifest::decode(&existing)
                .map_err(|e| format!("refusing to save compaction manifest {}: existing does not decode ({e}); previous generation preserved", path.display()))?;
            let existing_manifest = verify_signed_compaction_manifest(trust, &existing_signed)
                .map_err(|e| format!("refusing to save compaction manifest {}: existing does not authenticate ({e}); previous generation preserved", path.display()))?;
            check_compaction_manifest_not_rolled_back(&existing_manifest, &manifest).map_err(
                |e| {
                    format!(
                        "refusing to save compaction manifest {}: {e}",
                        path.display()
                    )
                },
            )?;
            if bytes == existing {
                // Idempotent re-save: preserve an authenticated
                // previous generation; only create/repair .prev
                // when missing or unauthenticated/unloadable.
                let previous_loadable =
                    matches!(&prev_state, PrevState::Fingerprint(_, b) if b.is_some());
                if !previous_loadable {
                    ensure_prev_unchanged(&prev_state)?;
                    ensure_file_unchanged(
                        path,
                        Some(&existing),
                        SIGNED_COMPACTION_MANIFEST_BYTES,
                        "compaction manifest",
                    )
                    .map_err(|e| e.to_string())?;
                    atomic_write(&previous, &existing)?;
                }
                return Ok(());
            }
            // Never copy an older/forked primary over a newer
            // authenticated .prev (swapped-pair crash window):
            // the primary must itself not roll back the previous
            // generation before it may replace it.
            let primary_dominates_prev = match &prev_state {
                PrevState::Fingerprint(prev_fingerprint, prev_box) => match prev_box.as_ref() {
                    Some(prev_manifest) => {
                        (existing_manifest != *prev_manifest
                            && check_compaction_manifest_not_rolled_back(
                                prev_manifest,
                                &existing_manifest,
                            )
                            .is_ok())
                            || file_fingerprint(&existing) == *prev_fingerprint
                    }
                    None => true,
                },
                PrevState::Absent | PrevState::Unreadable => true,
            };
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(
                path,
                Some(&existing),
                SIGNED_COMPACTION_MANIFEST_BYTES,
                "compaction manifest",
            )
            .map_err(|e| e.to_string())?;
            if primary_dominates_prev {
                atomic_write(&previous, &existing)?;
                ensure_file_unchanged(
                    path,
                    Some(&existing),
                    SIGNED_COMPACTION_MANIFEST_BYTES,
                    "compaction manifest",
                )
                .map_err(|e| e.to_string())?;
            }
            atomic_write(path, &bytes)
        }
    }
}

/// Load a signed compaction manifest file (exact size, capped
/// before reading). Parsing never implies trust: verify against a
/// [`PinnedSigner`] next.
pub fn load_signed_compaction_manifest(path: &Path) -> Result<SignedCompactionManifest, String> {
    let bytes = read_file_bounded(
        path,
        SIGNED_COMPACTION_MANIFEST_BYTES,
        "compaction manifest",
    )?;
    SignedCompactionManifest::decode(&bytes)
}

/// The three files of a compacted set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactPaths {
    pub snapshot: PathBuf,
    pub journal: PathBuf,
    pub anchor: PathBuf,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "compacted".into());
    name.push(suffix);
    path.with_file_name(name)
}

/// Lexically normalized absolute path, with symlinks resolved
/// for existing files and for the parent of nonexistent files.
fn normalized_path(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    // Resolve symlinks for existing files and for the
    // parent of nonexistent files.
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (out.parent(), out.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    out
}

/// True when two paths name the same file: same normalized path,
/// or same (device, inode) for existing files (hardlinks).
fn paths_alias(a: &Path, b: &Path) -> bool {
    if normalized_path(a) == normalized_path(b) {
        return true;
    }
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => file_identity(&x) == file_identity(&y) && file_identity(&x) != (0, 0),
        _ => false,
    }
}

impl CompactPaths {
    /// All live and derived (.next/.prev) paths must be
    /// pairwise distinct after lexical normalization, so staging a
    /// generation can never overwrite a live file.
    pub fn validate(&self) -> Result<(), String> {
        let next = self.next_paths();
        let previous = self.previous_paths();
        let all = [
            &self.snapshot,
            &self.journal,
            &self.anchor,
            &next.snapshot,
            &next.journal,
            &next.anchor,
            &previous.snapshot,
            &previous.journal,
            &previous.anchor,
        ];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                if paths_alias(all[i], all[j]) {
                    return Err(format!(
                        "compact paths alias: {} and {} are the same file (D-21)",
                        all[i].display(),
                        all[j].display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// The staged next generation: `<file>.next` beside each live
    /// file. Written and verified from disk before any live file is
    /// replaced; kept intact until the live set verifies, so an
    /// interrupted commit can be finished by
    /// [`recover_compacted_files`].
    pub fn next_paths(&self) -> CompactPaths {
        CompactPaths {
            snapshot: with_suffix(&self.snapshot, ".next"),
            journal: with_suffix(&self.journal, ".next"),
            anchor: with_suffix(&self.anchor, ".next"),
        }
    }

    /// The previous generation: `<file>.prev` beside each live file.
    /// [`compact_files`] copies the verified live set here before
    /// committing the next generation, so an interrupted commit can
    /// be rolled back by [`recover_compacted_files`]. For a
    /// pre-compaction plain set there is no anchor, so
    /// `previous_paths().anchor` is absent — that absence is part of
    /// the generation's identity. Restoring this generation is a
    /// rollback to older state.
    pub fn previous_paths(&self) -> CompactPaths {
        CompactPaths {
            snapshot: previous_generation_path(&self.snapshot),
            journal: previous_generation_path(&self.journal),
            anchor: previous_generation_path(&self.anchor),
        }
    }
}

/// Load a compacted set from disk (anchor required), verifying the
/// snapshot and anchor integrity and the retained chain, but not
/// replaying. Use [`verify_files`] for the full check.
pub fn load_compacted(
    paths: &CompactPaths,
) -> Result<(Snapshot, AnchorProof, Vec<JournalRecord>), String> {
    paths.validate()?;
    let snapshot = load_snapshot(&paths.snapshot)?;
    let anchor = load_anchor(&paths.anchor)?;
    let retained = read_retained_journal(&paths.journal, &anchor)?;
    verify_anchor_binding(&snapshot, &anchor, &retained)?;
    Ok((snapshot, anchor, retained))
}

/// Load and fully verify a compacted set from disk, including replay
/// of the retained suffix.
pub fn verify_files(
    paths: &CompactPaths,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<VerifyReport, String> {
    let (snapshot, anchor, retained) = load_compacted(paths)?;
    verify_compacted(&snapshot, &anchor, &retained, lookup_tables, workers)
}

/// Verify a set that may be plain (snapshot + genesis journal, no
/// anchor file) or compacted (anchor present). Used for the live set
/// and for the previous generation, whose anchor may be absent.
fn verify_any_set(
    paths: &CompactPaths,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<VerifyReport, String> {
    if paths.anchor.exists() {
        return verify_files(paths, lookup_tables, workers);
    }
    let snapshot = load_snapshot(&paths.snapshot)?;
    let folded_root = snapshot.state_root();
    let records = read_journal(&paths.journal)?;
    let head_hash = records
        .last()
        .map(|r| r.record_hash)
        .unwrap_or(GENESIS_HASH);
    let retained_records = records.len();
    let (pipeline, report) = replay(snapshot, &records, lookup_tables, workers)?;
    Ok(VerifyReport {
        pruned_count: 0,
        retained_records,
        folded_root,
        final_root: report.final_root,
        head_hash,
        final_next_seq: pipeline.next_seq(),
    })
}

fn copy_file_atomic(src: &Path, dst: &Path, max_bytes: u64, what: &str) -> Result<(), String> {
    let bytes = read_file_bounded(src, max_bytes, what)?;
    atomic_write(dst, &bytes)
}

/// Replace the live set at `dst` with the generation at `src` by
/// copying (the source generation stays intact for retry): snapshot,
/// then journal, then anchor last as the commit marker. When the
/// source generation has no anchor (a plain previous set), the live
/// anchor is removed last instead.
fn install_generation(src: &CompactPaths, dst: &CompactPaths) -> Result<(), String> {
    copy_file_atomic(
        &src.snapshot,
        &dst.snapshot,
        MAX_SNAPSHOT_FILE_BYTES,
        "snapshot",
    )?;
    copy_file_atomic(
        &src.journal,
        &dst.journal,
        MAX_JOURNAL_FILE_BYTES,
        "journal",
    )?;
    if src.anchor.exists() {
        copy_file_atomic(&src.anchor, &dst.anchor, ANCHOR_FILE_BYTES, "anchor")?;
    } else if dst.anchor.exists() {
        std::fs::remove_file(&dst.anchor)
            .map_err(|e| format!("cannot remove stale anchor {}: {e}", dst.anchor.display()))?;
        // The anchor removal is the commit marker for a plain
        // generation: if its directory entry is not durable, a
        // crash can resurrect the stale anchor beside the plain
        // set. Report that instead of claiming a clean install;
        // the source generation is intact for retry.
        sync_parent_dir(&dst.anchor).map_err(|e| {
            format!(
                "cannot sync directory after removing stale anchor {}: {e}",
                dst.anchor.display()
            )
        })?;
    }
    Ok(())
}

fn remove_generation(paths: &CompactPaths) {
    let _ = std::fs::remove_file(&paths.snapshot);
    let _ = std::fs::remove_file(&paths.journal);
    let _ = std::fs::remove_file(&paths.anchor);
    let _ = sync_parent_dir(&paths.snapshot);
    let _ = sync_parent_dir(&paths.journal);
    let _ = sync_parent_dir(&paths.anchor);
}

/// Bounded streaming fingerprint of a file set: metadata length is
/// checked against the same caps as the loaders before reading, and
/// hashing streams in fixed chunks, so fingerprinting an oversize
/// or sparse file never allocates or reads it whole. An oversize
/// file fingerprints as its length with a zero hash (distinct from
/// any in-cap file of that length, which cannot exist).
fn file_set_fingerprint(paths: &CompactPaths) -> Vec<Option<(u64, [u8; 32])>> {
    use std::io::Read as _;
    [
        (&paths.snapshot, MAX_SNAPSHOT_FILE_BYTES),
        (&paths.journal, MAX_JOURNAL_FILE_BYTES),
        (&paths.anchor, ANCHOR_FILE_BYTES),
    ]
    .iter()
    .map(|(path, max_bytes)| {
        // Never open FIFO/device/symlink here either.
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Some((u64::MAX, [0; 32]));
        }
        if metadata.len() > *max_bytes {
            return Some((metadata.len(), [0; 32]));
        }
        let mut file = open_no_follow(path, false, false).ok()?;
        let opened = file.metadata().ok()?;
        if !opened.is_file() || file_identity(&opened) != file_identity(&metadata) {
            return Some((u64::MAX, [0; 32]));
        }
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let read = file.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > *max_bytes {
                return Some((total, [0; 32]));
            }
            hasher.update(&buffer[..read]);
        }
        Some((total, hasher.finalize()))
    })
    .collect()
}

/// Progress the live set provably reached, even when it no longer
/// fully verifies: anchor pruned count plus the hash-verified
/// retained-journal prefix (or the plain journal prefix when no
/// anchor loads). Recovery generations behind this progress are
/// stale and must not overwrite newer live history; the operator
/// salvages the live prefix instead.
fn live_verified_progress(paths: &CompactPaths) -> u64 {
    if let Ok(anchor) = load_anchor(&paths.anchor) {
        // Unkeyed anchor progress counts only when corroborated:
        // bound to the live snapshot, or (snapshot corrupt — the case
        // recovery exists for) the retained journal chain-verifies
        // from the anchor's last pruned hash with no dropped tail.
        // An uncorroborated anchor is a hint that cannot veto recovery;
        // a corroborated one must, or recovery silently rolls back
        // the retained records appended after the generation staged.
        let bound = anchor.seen_hash != [0; 32]
            && load_snapshot(&paths.snapshot).is_ok_and(|snap| {
                anchor.snapshot_hash == snapshot_full_hash(&snap)
                    && anchor.seen_hash == snapshot_seen_hash(&snap)
                    && anchor.folded_root == snap.state_root()
                    && anchor.next_seq == snap.next_seq
            });
        let salvage = read_file_bounded(&paths.journal, MAX_JOURNAL_FILE_BYTES, "journal")
            .ok()
            .map(|bytes| salvage_journal_bytes(&bytes, anchor.last_pruned_hash));
        let chain_corroborated = anchor.seen_hash != [0; 32]
            && anchor.snapshot_hash != [0; 32]
            && salvage
                .as_ref()
                .is_some_and(|s| !s.records.is_empty() && s.dropped_bytes == 0);
        let pruned = if bound || chain_corroborated {
            anchor
                .pruned_count
                .min(crate::persist::MAX_JOURNAL_RECORDS as u64)
        } else {
            0
        };
        let retained = salvage.map(|s| s.records.len() as u64).unwrap_or(0);
        return pruned.saturating_add(retained);
    }
    if let Ok(bytes) = read_file_bounded(&paths.journal, MAX_JOURNAL_FILE_BYTES, "journal") {
        let salvage = salvage_journal_bytes(&bytes, GENESIS_HASH);
        return salvage.records.len() as u64;
    }
    0
}

/// Compact the set at `paths` in place, crash-safely (see module
/// docs for the generation protocol).
///
/// Input may be a plain snapshot + genesis journal with no anchor
/// file yet, or an already-compacted set with an anchor
/// (re-compaction accumulates the pruned count). The live set must
/// verify before anything is written; the new set is staged in the
/// `.next` generation and re-verified from disk, the old live set is
/// preserved in `.prev`, and only then is the live set replaced
/// (anchor last). If replacement fails or the process crashes
/// mid-commit, both generations survive and
/// [`recover_compacted_files`] finishes or rolls back explicitly.
pub fn compact_files(
    paths: &CompactPaths,
    policy: &RetentionPolicy,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<CompactionReport, String> {
    paths.validate()?;
    // Serialize cooperating compact/recover/save operations on
    // this set for the whole generation protocol. Journal
    // appends are deliberately not blocked (they take the journal
    // lock); an append landing mid-compaction is caught by the
    // live-fingerprint rechecks and compaction refuses to commit
    // over it.
    let _lock = acquire_save_lock(&paths.snapshot)
        .map_err(|e| format!("cannot lock compacted set for compaction: {e}"))?;
    // TOCTOU: fingerprint live files, recheck after verify
    // before loading/committing from them.
    let live_fingerprint = file_set_fingerprint(paths);
    let live_verify = verify_any_set(paths, lookup_tables.clone(), workers).map_err(|e| {
        format!(
            "refusing to compact: live set does not verify ({e}); run recover_compacted_files first so recovery generations are not overwritten"
        )
    })?;

    if file_set_fingerprint(paths) != live_fingerprint {
        return Err(
            "live compacted set changed during verification; refusing to compact (D-21)"
                .to_string(),
        );
    }
    // A complete, verified `.next` generation that is not behind
    // the live set is an interrupted compaction's intended result:
    // staging over it would destroy recovery material. A `.next`
    // strictly behind the live set is stale cleanup from a crash
    // after a successful commit and may be overwritten.
    let next = paths.next_paths();
    if next.snapshot.exists()
        && next.journal.exists()
        && next.anchor.exists()
        && let Ok(next_verify) = verify_files(&next, lookup_tables.clone(), workers)
        && next_verify.total_records() >= live_verify.total_records()
        && next_verify.pruned_count >= live_verify.pruned_count
        && file_set_fingerprint(&next) != live_fingerprint
    {
        return Err(
                    "refusing to compact: a verified next generation already exists (interrupted compaction); run recover_compacted_files first so it is not overwritten"
                        .to_string(),
                );
    }
    // Load from the exact fingerprinted bytes, not by re-opening
    // each file: a set swapped between verification and load
    // (then swapped back before the commit fingerprint check)
    // must not be what gets compacted and committed.
    fn fingerprint_of(bytes: &[u8]) -> Option<(u64, [u8; 32])> {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Some((bytes.len() as u64, hasher.finalize()))
    }
    let snapshot_bytes = read_file_bounded(&paths.snapshot, MAX_SNAPSHOT_FILE_BYTES, "snapshot")?;
    let journal_bytes = read_file_bounded(&paths.journal, MAX_JOURNAL_FILE_BYTES, "journal")?;
    if fingerprint_of(&snapshot_bytes) != live_fingerprint[0]
        || fingerprint_of(&journal_bytes) != live_fingerprint[1]
    {
        return Err(
            "live compacted set changed during compaction load; refusing to compact (D-21)"
                .to_string(),
        );
    }
    let base = decode_snapshot(&snapshot_bytes)?;
    let (records, prior_anchor) = if live_fingerprint[2].is_some() {
        let anchor_bytes = read_file_bounded(&paths.anchor, ANCHOR_FILE_BYTES, "anchor")?;
        if fingerprint_of(&anchor_bytes) != live_fingerprint[2] {
            return Err(
                "live compacted set changed during compaction load; refusing to compact (D-21)"
                    .to_string(),
            );
        }
        let anchor = decode_anchor(&anchor_bytes)?;
        let retained = parse_retained_journal(&journal_bytes, anchor.last_pruned_hash)?;
        (retained, Some(anchor))
    } else {
        if paths.anchor.exists() {
            return Err(
                "live compacted set changed during compaction load (anchor appeared); refusing to compact (D-21)"
                    .to_string(),
            );
        }
        (parse_retained_journal(&journal_bytes, GENESIS_HASH)?, None)
    };

    let compacted = compact(
        base,
        &records,
        prior_anchor.as_ref(),
        policy,
        lookup_tables.clone(),
        workers,
    )?;

    // Stage into a fresh unique generation; only replace.next
    // after verification, never delete pre-existing .next on failure.
    use std::sync::atomic::{AtomicU64, Ordering};
    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
    // Staging names are predictable (pid + counter), so a crafted
    // live/next/prev path could alias one and staging would
    // overwrite a live file. Pick a stage id whose three paths
    // alias nothing protected and not each other.
    let previous = paths.previous_paths();
    let protected = [
        &paths.snapshot,
        &paths.journal,
        &paths.anchor,
        &next.snapshot,
        &next.journal,
        &next.anchor,
        &previous.snapshot,
        &previous.journal,
        &previous.anchor,
    ];
    let mut staging = None;
    for _ in 0..1024 {
        let stage_id = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = CompactPaths {
            snapshot: with_suffix(
                &next.snapshot,
                &format!(".staging-{}-{stage_id}", std::process::id()),
            ),
            journal: with_suffix(
                &next.journal,
                &format!(".staging-{}-{stage_id}", std::process::id()),
            ),
            anchor: with_suffix(
                &next.anchor,
                &format!(".staging-{}-{stage_id}", std::process::id()),
            ),
        };
        let candidate_paths = [&candidate.snapshot, &candidate.journal, &candidate.anchor];
        let aliases = candidate_paths.iter().any(|c| {
            protected.iter().any(|p| paths_alias(c, p))
                || candidate_paths
                    .iter()
                    .filter(|other| !std::ptr::eq(*other, c))
                    .any(|other| paths_alias(c, other))
        });
        if !aliases {
            staging = Some(candidate);
            break;
        }
    }
    let staging = staging.ok_or_else(|| {
        "cannot find a non-aliasing staging generation path; refusing to compact".to_string()
    })?;
    let staged = (|| -> Result<(), String> {
        atomic_write(&staging.snapshot, &encode_snapshot(&compacted.snapshot))?;
        atomic_write(
            &staging.journal,
            &encode_retained_journal(&compacted.retained),
        )?;
        atomic_write(&staging.anchor, &encode_anchor(&compacted.anchor))?;
        let verify = verify_files(&staging, lookup_tables.clone(), workers)?;
        if verify.final_root != compacted.report.root_before {
            return Err(format!(
                "compaction staging verification failed: final root {}, expected {}",
                to_hex(&verify.final_root),
                to_hex(&compacted.report.root_before)
            ));
        }
        install_generation(&staging, &next)
    })();
    remove_generation(&staging);
    if let Err(e) = staged {
        return Err(format!(
            "compaction staging failed, live set and pre-existing next generation untouched: {e}"
        ));
    }

    // The live set must not have moved while staging: committing
    // over appends that landed during compaction would lose them.
    if file_set_fingerprint(paths) != live_fingerprint {
        return Err(
            "live compacted set changed during compaction staging; refusing to commit over newer history (next generation staged, live untouched)"
                .to_string(),
        );
    }
    let staged_fingerprint = file_set_fingerprint(&next);

    // Preserve the verified live set as the previous generation.
    // The anchor's presence/absence is part of that generation.
    let previous = paths.previous_paths();
    let preserved = (|| -> Result<(), String> {
        copy_file_atomic(
            &paths.snapshot,
            &previous.snapshot,
            MAX_SNAPSHOT_FILE_BYTES,
            "snapshot",
        )?;
        copy_file_atomic(
            &paths.journal,
            &previous.journal,
            MAX_JOURNAL_FILE_BYTES,
            "journal",
        )?;
        if paths.anchor.exists() {
            copy_file_atomic(&paths.anchor, &previous.anchor, ANCHOR_FILE_BYTES, "anchor")?;
        } else if previous.anchor.exists() {
            std::fs::remove_file(&previous.anchor).map_err(|e| {
                format!(
                    "cannot remove stale previous anchor {}: {e}",
                    previous.anchor.display()
                )
            })?;
            sync_parent_dir(&previous.anchor).map_err(|e| {
                format!(
                    "cannot sync directory after removing stale previous anchor {}: {e}",
                    previous.anchor.display()
                )
            })?;
        }
        Ok(())
    })();
    if let Err(e) = preserved {
        return Err(format!(
            "compaction could not preserve the previous generation, live set untouched and next generation staged: {e}"
        ));
    }

    // Commit by copying next -> live (anchor last). The next
    // generation stays intact until the live set verifies, so a
    // failure or crash here is recoverable either way. Both sets
    // are re-fingerprinted first: neither may have moved since
    // verification.
    if file_set_fingerprint(paths) != live_fingerprint
        || file_set_fingerprint(&next) != staged_fingerprint
    {
        return Err(
            "live or staged compacted set changed before commit; refusing to commit (generations preserved — run recover_compacted_files)"
                .to_string(),
        );
    }
    install_generation(&next, paths).map_err(|e| {
        format!(
            "compaction commit interrupted ({e}); live set may be mixed, next and previous generations are preserved — run recover_compacted_files"
        )
    })?;
    verify_files(paths, lookup_tables, workers).map_err(|e| {
        format!(
            "compaction commit did not verify ({e}); next and previous generations are preserved — run recover_compacted_files"
        )
    })?;
    remove_generation(&next);
    Ok(compacted.report)
}

/// What [`recover_compacted_files`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    /// The live set already verified; nothing was changed.
    LiveValid,
    /// The live set was mixed/invalid and the staged `.next`
    /// generation verified, so the interrupted compaction was
    /// finished.
    CompletedNextGeneration,
    /// The live set was mixed/invalid and no usable `.next`
    /// generation existed, so the `.prev` generation was restored.
    /// This is a rollback to the pre-compaction state.
    RestoredPreviousGeneration,
}

/// Result of [`recover_compacted_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReport {
    pub action: RecoveryAction,
    /// Verification of the live set after recovery.
    pub verify: VerifyReport,
}

/// Explicit crash recovery for a compacted set. If the live set
/// verifies, changes nothing. Otherwise finishes the `.next`
/// generation when it is complete and verifies (the interrupted
/// compaction's intended result), else restores the `.prev`
/// generation (a rollback, reported as such). The source generation
/// is copied, not moved, so recovery itself is retryable after a
/// crash. When no generation verifies, returns every reason and
/// leaves the live files as found.
pub fn recover_compacted_files(
    paths: &CompactPaths,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<RecoveryReport, String> {
    recover_compacted_files_expect_anchor(paths, lookup_tables, workers, false)
}

/// Recovery with anchor expectation: when `expect_anchor`
/// is true, a missing live anchor is NOT treated as a plain
/// genesis set (deleting the anchor + substituting a plain journal
/// must not present rollback as valid).
///
/// Generation ordering: a generation whose total records are behind
/// the live set's hash-verified progress (anchor pruned count plus
/// verified retained prefix) is stale and is never installed over
/// newer live history — salvaging the live prefix is the operator
/// path there. A complete verified `.next` that is exactly the
/// compaction of the still-valid live set is finished even though
/// the live set verifies, because that is a crash before the commit
/// started, not a healthy set with junk beside it. "Exactly" is
/// proven by recomputing the compaction of the live set:
/// total/root/head equality alone does not bind the folded
/// snapshot's seen-set, so a crafted `.next` with the seen-set
/// emptied and every unkeyed hash recomputed satisfied the old
/// check and recovery installed it, re-enabling replay of folded
/// transactions. Recomputation also covers the fold-nothing
/// compaction of a plain set (pruned count unchanged, anchor newly
/// staged): the old `pruned_count > live` condition left that
/// `.next` unfinished while [`compact_files`] refused to stage
/// over it, deadlocking the operator between the two.
/// True only when the `.next` generation is byte-for-byte
/// (snapshot, anchor, retained records) the compaction of the
/// still-valid live set retaining exactly as many records as
/// `.next` retains. Any load/replay failure or mismatch is false:
/// recovery then leaves the valid live set alone rather than
/// installing a generation it cannot prove is the interrupted
/// compaction's result. Cost is one replay of the live journal,
/// paid only when a complete verified `.next` sits beside a valid
/// live set.
fn next_is_exact_compaction_of_live(
    paths: &CompactPaths,
    next: &CompactPaths,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> bool {
    let Ok((next_snapshot, next_anchor, next_retained)) = load_compacted(next) else {
        return false;
    };
    let (base, records, prior_anchor) = if paths.anchor.exists() {
        match load_compacted(paths) {
            Ok((snapshot, anchor, retained)) => (snapshot, retained, Some(anchor)),
            Err(_) => return false,
        }
    } else {
        match (load_snapshot(&paths.snapshot), read_journal(&paths.journal)) {
            (Ok(snapshot), Ok(records)) => (snapshot, records, None),
            _ => return false,
        }
    };
    if next_retained.len() > records.len() {
        return false;
    }
    match compact(
        base,
        &records,
        prior_anchor.as_ref(),
        &RetentionPolicy::keep_last(next_retained.len()),
        lookup_tables,
        workers,
    ) {
        // Compare canonical snapshot encodings, not the structs:
        // a folded snapshot's in-memory seen order is pipeline
        // presentation order, while the staged file (and its
        // decode) is sorted — struct equality would reject the
        // genuine generation.
        Ok(recomputed) => {
            encode_snapshot(&recomputed.snapshot) == encode_snapshot(&next_snapshot)
                && recomputed.anchor == next_anchor
                && recomputed.retained == next_retained
        }
        Err(_) => false,
    }
}

pub fn recover_compacted_files_expect_anchor(
    paths: &CompactPaths,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
    expect_anchor: bool,
) -> Result<RecoveryReport, String> {
    paths.validate()?;
    // Serialize against cooperating compact/recover/save on this
    // set: recovery installs a whole generation, and a concurrent
    // compaction installing another would interleave the three
    // files into a mixed set neither operation verified.
    let _lock = acquire_save_lock(&paths.snapshot)
        .map_err(|e| format!("cannot lock compacted set for recovery: {e}"))?;
    let live_progress = live_verified_progress(paths);
    let next = paths.next_paths();
    let previous = paths.previous_paths();

    if expect_anchor && !paths.anchor.exists() {
        // Live is invalid by definition here; generations must be
        // anchored and not behind live verified progress.
        let mut reasons = Vec::new();
        for (generation, action, label) in [
            (&next, RecoveryAction::CompletedNextGeneration, "next"),
            (
                &previous,
                RecoveryAction::RestoredPreviousGeneration,
                "previous",
            ),
        ] {
            if !generation.anchor.exists() {
                reasons.push(format!("{label} generation has no anchor"));
                continue;
            }
            match verify_files(generation, lookup_tables.clone(), workers) {
                Ok(verify) if verify.total_records() >= live_progress => {
                    install_generation(generation, paths)?;
                    let verify = verify_files(paths, lookup_tables, workers)?;
                    if action == RecoveryAction::CompletedNextGeneration {
                        remove_generation(&next);
                    }
                    return Ok(RecoveryReport { action, verify });
                }
                Ok(verify) => reasons.push(format!(
                    "{label} generation is stale ({} total records, live verified progress {live_progress})",
                    verify.total_records()
                )),
                Err(e) => reasons.push(format!("{label} generation unusable ({e})")),
            }
        }
        return Err(format!(
            "live anchor missing but anchor expected; no anchored generation is usable: {}",
            reasons.join("; ")
        ));
    }

    let live_error = match verify_any_set(paths, lookup_tables.clone(), workers) {
        Ok(live_verify) => {
            // Crash before commit: live is the old valid set and
            // `.next` is its exact compaction. Finish it.
            if next.snapshot.exists()
                && next.journal.exists()
                && next.anchor.exists()
                && let Ok(next_verify) = verify_files(&next, lookup_tables.clone(), workers)
            {
                // `>=`, not `>`: a fold-nothing compaction
                // of a plain set stages an anchor with the pruned
                // count unchanged, and an identical `.next` left
                // by a crash after commit is cleanup, not junk.
                // Exact recomputation is the real gate (see
                // `next_is_exact_compaction_of_live`); the summary
                // comparisons are cheap pre-filters.
                let is_interrupted_compaction = next_verify.total_records()
                    == live_verify.total_records()
                    && next_verify.pruned_count >= live_verify.pruned_count
                    && next_verify.final_root == live_verify.final_root
                    && next_verify.head_hash == live_verify.head_hash
                    && next_verify.final_next_seq == live_verify.final_next_seq
                    && next_is_exact_compaction_of_live(
                        paths,
                        &next,
                        lookup_tables.clone(),
                        workers,
                    );
                if is_interrupted_compaction {
                    install_generation(&next, paths).map_err(|e| {
                            format!(
                                "recovery could not finish the next generation ({e}); it is preserved, retry recover_compacted_files"
                            )
                        })?;
                    let verify = verify_files(paths, lookup_tables, workers).map_err(|e| {
                            format!("recovery finished the next generation but the live set does not verify ({e}); generations preserved, retry recover_compacted_files")
                        })?;
                    remove_generation(&next);
                    return Ok(RecoveryReport {
                        action: RecoveryAction::CompletedNextGeneration,
                        verify,
                    });
                }
            }
            return Ok(RecoveryReport {
                action: RecoveryAction::LiveValid,
                verify: live_verify,
            });
        }
        Err(e) => e,
    };

    // A `.next` older than `.prev` (lower pruned_count) must not
    // win over the newer previous generation, and neither may a
    // generation behind live verified progress.
    let next_pruned = load_anchor(&next.anchor).map(|a| a.pruned_count).ok();
    let previous_pruned = load_anchor(&previous.anchor).map(|a| a.pruned_count).ok();
    let next_is_stale = matches!(
        (next_pruned, previous_pruned),
        (Some(next_count), Some(previous_count)) if next_count < previous_count
    );
    let next_error = if next_is_stale {
        "next generation is older than previous generation (stale)".to_string()
    } else if next.snapshot.exists() && next.journal.exists() && next.anchor.exists() {
        match verify_files(&next, lookup_tables.clone(), workers) {
            Ok(verify) if verify.total_records() < live_progress => format!(
                "next generation is stale ({} total records, live verified progress {live_progress}); salvage the live journal prefix instead of rolling back",
                verify.total_records()
            ),
            Ok(_) => {
                install_generation(&next, paths).map_err(|e| {
                    format!(
                        "recovery could not finish the next generation ({e}); it is preserved, retry recover_compacted_files"
                    )
                })?;
                let verify = verify_files(paths, lookup_tables, workers).map_err(|e| {
                    format!("recovery finished the next generation but the live set does not verify ({e}); generations preserved, retry recover_compacted_files")
                })?;
                remove_generation(&next);
                return Ok(RecoveryReport {
                    action: RecoveryAction::CompletedNextGeneration,
                    verify,
                });
            }
            Err(e) => e,
        }
    } else {
        "no complete next generation".to_string()
    };

    match verify_any_set(&previous, lookup_tables.clone(), workers) {
        Ok(verify) if verify.total_records() < live_progress => Err(format!(
            "cannot recover compacted set: live set invalid ({live_error}); next generation unusable ({next_error}); previous generation is stale ({} total records, live verified progress {live_progress}); live files left as found — salvage the live journal prefix instead of rolling back",
            verify.total_records()
        )),
        Ok(_) => {
            install_generation(&previous, paths).map_err(|e| {
                format!(
                    "recovery could not restore the previous generation ({e}); it is preserved, retry recover_compacted_files"
                )
            })?;
            let verify = verify_any_set(paths, lookup_tables, workers).map_err(|e| {
                format!("recovery restored the previous generation but the live set does not verify ({e}); generations preserved, retry recover_compacted_files")
            })?;
            Ok(RecoveryReport {
                action: RecoveryAction::RestoredPreviousGeneration,
                verify,
            })
        }
        Err(previous_error) => Err(format!(
            "cannot recover compacted set: live set invalid ({live_error}); next generation unusable ({next_error}); previous generation unusable ({previous_error}); live files left as found"
        )),
    }
}

/// Sync of `path`'s parent directory so a rename/removal in it
/// is durable. Callers on a commit path propagate the error;
/// best-effort cleanup callers ignore it explicitly.
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir: &Path = dir.unwrap_or_else(|| Path::new("."));
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Atomically replace `path` with `bytes` (temp + sync + rename).
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_bytes(path, bytes)
        .map_err(|e| format!("cannot write {} atomically: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::{Journal, save_snapshot};
    use crate::pipeline::Pipeline;
    use crate::state::{AccountState, State};
    use crate::types::account_id;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "shc-compact-test-{}-{unique}-{tag}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn paths(&self) -> CompactPaths {
            CompactPaths {
                snapshot: self.0.join("snapshot.bin"),
                journal: self.0.join("journal.bin"),
                anchor: self.0.join("anchor.bin"),
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Signed legacy System Program transfer wire transaction, as in
    /// the `persist` tests. Distinct blockhashes make distinct txs.
    fn signed_transfer(
        seed: [u8; 32],
        to: AccountId,
        lamports: u64,
        blockhash: [u8; 32],
    ) -> (AccountId, Vec<u8>) {
        use crate::auth::sign_message;
        use crate::wire::{
            CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
            encode_transaction, system_transfer_data,
        };
        let payer = sign_message(&seed, b"").1;
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let message = encode_legacy_message(
            &header,
            &[payer, to, SYSTEM_PROGRAM_ID],
            &blockhash,
            &[CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(lamports),
            }],
        );
        let signature = sign_message(&seed, &message).0;
        (payer, encode_transaction(&[signature], &message))
    }

    /// Base snapshot (payer funded, recipient at 1_000) plus a journal
    /// of four one-transfer batches (100/200/300/400 to the recipient)
    /// written through the real `persist` journal. Returns the paths,
    /// the original records, the final root, and the recipient.
    fn setup_four_batches(
        tag: &str,
    ) -> (
        TempDir,
        CompactPaths,
        Vec<JournalRecord>,
        [u8; 32],
        AccountId,
    ) {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let seed = [7u8; 32];
        let recipient = account_id(555);
        let (payer, _) = signed_transfer(seed, recipient, 1, [0u8; 32]);

        let mut state = State::new();
        state.insert(
            payer,
            AccountState {
                lamports: 10_000_000,
                owner: [0; 32],
                data: Vec::new(),
                nonce: 0,
                version: 1,
            },
        );
        state.insert(
            recipient,
            AccountState {
                lamports: 1_000,
                owner: [0; 32],
                data: Vec::new(),
                nonce: 0,
                version: 1,
            },
        );

        let mut pipeline = Pipeline::new(state);
        save_snapshot(&paths.snapshot, &snapshot_of(&pipeline)).expect("save base snapshot");
        let mut journal = Journal::open(&paths.journal).expect("open journal");
        for (i, amount) in [100u64, 200, 300, 400].iter().enumerate() {
            let batch = vec![signed_transfer(seed, recipient, *amount, [(i + 1) as u8; 32]).1];
            let seq_start = pipeline.next_seq();
            let report = pipeline.process_batch(&batch, 2);
            assert_eq!(report.metrics.committed, 1, "batch {i} must commit");
            journal
                .append_batch(seq_start, &batch, report.state_root)
                .expect("journal batch");
        }
        drop(journal);

        let final_root = pipeline.engine().state.state_root();
        assert_eq!(
            pipeline.engine().state.get(&recipient).unwrap().lamports,
            2_000
        );
        let records = read_journal(&paths.journal).expect("read original journal");
        assert_eq!(records.len(), 4);
        (dir, paths, records, final_root, recipient)
    }

    #[test]
    fn compact_and_replay_same_root() {
        let (_dir, paths, records, final_root, recipient) = setup_four_batches("same-root");
        let original_journal_bytes = std::fs::read(&paths.journal).expect("raw journal");

        let report = compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 2)
            .expect("compact");
        assert_eq!(report.records_before, 4);
        assert_eq!(report.folded, 3);
        assert_eq!(report.retained, 1);
        assert_eq!(report.pruned_total, 3);
        assert_eq!(report.root_before, final_root);
        assert_eq!(report.root_after, final_root);
        assert!(report.journal_bytes_retained < report.journal_bytes_before);

        // Anchor links the retained suffix to the last pruned record.
        let (snapshot, anchor, retained) = load_compacted(&paths).expect("load compacted");
        assert_eq!(anchor.pruned_count, 3);
        assert_eq!(anchor.last_pruned_hash, records[2].record_hash);
        assert_eq!(anchor.folded_root, records[2].expected_root);
        assert_eq!(anchor.folded_root, snapshot.state_root());
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0], records[3]);
        assert_eq!(retained[0].prev_hash, anchor.last_pruned_hash);

        // Retained bytes are the exact suffix of the original journal.
        let retained_bytes = std::fs::read(&paths.journal).expect("raw retained journal");
        let prefix_len: u64 = records[..3].iter().map(record_encoded_len).sum();
        assert_eq!(
            retained_bytes,
            original_journal_bytes[prefix_len as usize..]
        );

        // Full verification replays the retained batch to the same
        // final root and balance as the original run.
        let verify = verify_files(&paths, BTreeMap::new(), 2).expect("verify compacted");
        assert_eq!(verify.final_root, final_root);
        assert_eq!(verify.pruned_count, 3);
        assert_eq!(verify.retained_records, 1);
        assert_eq!(verify.head_hash, records[3].record_hash);
        let (replayed, _) = replay(snapshot, &retained, BTreeMap::new(), 2).expect("replay");
        assert_eq!(
            replayed.engine().state.get(&recipient).unwrap().lamports,
            2_000
        );
    }

    #[test]
    fn recompact_accumulates_anchor_and_appends_continue_chain() {
        let (_dir, paths, records, final_root, _recipient) = setup_four_batches("recompact");

        compact_files(&paths, &RetentionPolicy::keep_last(2), BTreeMap::new(), 2)
            .expect("first compact");
        let report = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 2)
            .expect("second compact");
        assert_eq!(report.records_before, 2);
        assert_eq!(report.folded, 2);
        assert_eq!(report.retained, 0);
        assert_eq!(report.pruned_total, 4);
        assert_eq!(report.root_after, final_root);

        let (_snapshot, anchor, retained) = load_compacted(&paths).expect("load");
        assert!(retained.is_empty());
        assert_eq!(anchor.last_pruned_hash, records[3].record_hash);
        let verify = verify_files(&paths, BTreeMap::new(), 2).expect("verify");
        assert_eq!(verify.final_root, final_root);
        assert_eq!(verify.head_hash, records[3].record_hash);

        // Empty appends rejected; state unchanged.
        assert!(append_retained_batch(&paths.journal, &anchor, 4, &[], final_root).is_err());
        let verify =
            verify_files(&paths, BTreeMap::new(), 2).expect("verify after rejected append");
        assert_eq!(verify.retained_records, 0);
        assert_eq!(verify.final_root, final_root);
    }

    /// Five empty batches over an empty snapshot, correctly chained.
    /// Empty batches consume no sequence numbers, so every
    /// `seq_start` is 0 (replay checks sequence continuity).
    fn empty_batch_records(root: [u8; 32]) -> Vec<JournalRecord> {
        let mut records = Vec::new();
        let mut prev_hash = GENESIS_HASH;
        for _ in 0..5u64 {
            let mut record = JournalRecord {
                seq_start: 0,
                wire_txs: Vec::new(),
                expected_root: root,
                prev_hash,
                record_hash: GENESIS_HASH,
            };
            record.record_hash = compute_record_hash(&record);
            prev_hash = record.record_hash;
            records.push(record);
        }
        records
    }

    #[test]
    fn prune_respects_retention_policy() {
        let base = Snapshot {
            state: State::new(),
            seen: Vec::new(),
            next_seq: 0,
        };
        let root = base.state_root();
        let records = empty_batch_records(root);
        let one = record_encoded_len(&records[0]);

        // Keep-last limit.
        let compacted = compact(
            base.clone(),
            &records,
            None,
            &RetentionPolicy::keep_last(2),
            BTreeMap::new(),
            1,
        )
        .expect("keep last 2");
        assert_eq!(compacted.report.folded, 3);
        assert_eq!(compacted.retained.len(), 2);
        assert_eq!(compacted.anchor.pruned_count, 3);
        assert_eq!(compacted.anchor.last_pruned_hash, records[2].record_hash);
        assert_eq!(compacted.report.root_after, root);

        // Byte budget: exactly two records fit, one byte less fits one.
        let compacted = compact(
            base.clone(),
            &records,
            None,
            &RetentionPolicy::max_bytes(2 * one),
            BTreeMap::new(),
            1,
        )
        .expect("max bytes two");
        assert_eq!(compacted.retained.len(), 2);
        assert!(compacted.report.journal_bytes_retained <= 2 * one);

        let compacted = compact(
            base.clone(),
            &records,
            None,
            &RetentionPolicy::max_bytes(2 * one - 1),
            BTreeMap::new(),
            1,
        )
        .expect("max bytes just under two");
        assert_eq!(compacted.retained.len(), 1);

        // Budget smaller than one record folds everything; the budget
        // is never exceeded to keep a record.
        let compacted = compact(
            base.clone(),
            &records,
            None,
            &RetentionPolicy::max_bytes(one - 1),
            BTreeMap::new(),
            1,
        )
        .expect("max bytes under one record");
        assert_eq!(compacted.retained.len(), 0);
        assert_eq!(compacted.report.journal_bytes_retained, 0);

        // Both limits together: the stricter one wins.
        let both = RetentionPolicy {
            keep_last_entries: Some(1),
            max_retained_bytes: Some(10 * one),
        };
        let compacted =
            compact(base.clone(), &records, None, &both, BTreeMap::new(), 1).expect("both limits");
        assert_eq!(compacted.retained.len(), 1);

        // No limits retains everything and anchors at genesis.
        let compacted = compact(
            base,
            &records,
            None,
            &RetentionPolicy::default(),
            BTreeMap::new(),
            1,
        )
        .expect("no limits");
        assert_eq!(compacted.report.folded, 0);
        assert_eq!(compacted.retained.len(), 5);
        assert_eq!(compacted.anchor.pruned_count, 0);
        assert_eq!(compacted.anchor.last_pruned_hash, GENESIS_HASH);
    }

    #[test]
    fn tampered_anchor_and_journal_are_rejected() {
        let (_dir, paths, _records, _final_root, _recipient) = setup_four_batches("tamper");
        compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 2).expect("compact");
        verify_files(&paths, BTreeMap::new(), 2).expect("untampered verifies");

        // Flip a byte in the anchor's last_pruned_hash (offset 16).
        let anchor_bytes = std::fs::read(&paths.anchor).expect("raw anchor");
        let mut tampered = anchor_bytes.clone();
        tampered[16] ^= 0xff;
        std::fs::write(&paths.anchor, &tampered).expect("write tampered anchor");
        let err = verify_files(&paths, BTreeMap::new(), 2).expect_err("tampered anchor");
        assert!(err.contains("anchor"), "unexpected error: {err}");

        // Flip a byte in the anchor's folded_root (offset 48).
        let mut tampered = anchor_bytes.clone();
        tampered[48] ^= 0xff;
        std::fs::write(&paths.anchor, &tampered).expect("write tampered anchor");
        assert!(verify_files(&paths, BTreeMap::new(), 2).is_err());

        // Truncated anchor.
        std::fs::write(&paths.anchor, &anchor_bytes[..anchor_bytes.len() - 1])
            .expect("write truncated anchor");
        assert!(verify_files(&paths, BTreeMap::new(), 2).is_err());

        // Restore the anchor; tamper with the retained journal instead.
        std::fs::write(&paths.anchor, &anchor_bytes).expect("restore anchor");
        verify_files(&paths, BTreeMap::new(), 2).expect("restored verifies");
        let journal_bytes = std::fs::read(&paths.journal).expect("raw journal");
        let mut tampered = journal_bytes.clone();
        tampered[8] ^= 0xff; // first payload byte (seq_start)
        std::fs::write(&paths.journal, &tampered).expect("write tampered journal");
        assert!(verify_files(&paths, BTreeMap::new(), 2).is_err());
        std::fs::write(&paths.journal, &journal_bytes).expect("restore journal");

        // In-memory: mutating the anchor without recomputing the proof
        // hash is rejected, and recomputing the proof hash still fails
        // the snapshot binding (the binding is checked, not just the
        // self-hash).
        let (snapshot, anchor, retained) = load_compacted(&paths).expect("load");
        let mut mutated = anchor;
        mutated.folded_root[0] ^= 0xff;
        assert!(
            verify_compacted(&snapshot, &mutated, &retained, BTreeMap::new(), 1).is_err(),
            "mutated anchor, stale proof hash"
        );
        let rehashed = AnchorProof::new(
            anchor.pruned_count,
            anchor.last_pruned_hash,
            mutated.folded_root,
            anchor.next_seq,
        );
        let err = verify_compacted(&snapshot, &rehashed, &retained, BTreeMap::new(), 1)
            .expect_err("mutated anchor, recomputed proof hash");
        assert!(err.contains("folded_root"), "unexpected error: {err}");

        // An anchor pointing at the wrong chain head breaks the link
        // to the retained suffix.
        let wrong_head = AnchorProof::new(
            anchor.pruned_count,
            [0xab; 32],
            anchor.folded_root,
            anchor.next_seq,
        );
        assert!(
            verify_compacted(&snapshot, &wrong_head, &retained, BTreeMap::new(), 1).is_err(),
            "anchor head does not link to retained journal"
        );
    }

    #[test]
    fn empty_journal_compacts_to_genesis_anchor() {
        let dir = TempDir::new("empty");
        let paths = dir.paths();
        let mut state = State::new();
        state.insert(
            account_id(1),
            AccountState {
                lamports: 42,
                owner: [0; 32],
                data: vec![1, 2, 3],
                nonce: 0,
                version: 1,
            },
        );
        let snapshot = Snapshot {
            state,
            seen: Vec::new(),
            next_seq: 9,
        };
        let root = snapshot.state_root();
        save_snapshot(&paths.snapshot, &snapshot).expect("save snapshot");
        std::fs::write(&paths.journal, []).expect("empty journal");
        assert!(!paths.anchor.exists());

        let report = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1)
            .expect("compact empty");
        assert_eq!(report.records_before, 0);
        assert_eq!(report.folded, 0);
        assert_eq!(report.retained, 0);
        assert_eq!(report.pruned_total, 0);
        assert_eq!(report.root_before, root);
        assert_eq!(report.root_after, root);

        let (loaded, anchor, retained) = load_compacted(&paths).expect("load");
        assert_eq!(loaded.state_root(), root);
        assert_eq!(loaded.next_seq, 9);
        assert_eq!(anchor.pruned_count, 0);
        assert_eq!(anchor.last_pruned_hash, GENESIS_HASH);
        assert_eq!(anchor.folded_root, root);
        assert!(retained.is_empty());

        let verify = verify_files(&paths, BTreeMap::new(), 1).expect("verify empty");
        assert_eq!(verify.final_root, root);
        assert_eq!(verify.head_hash, GENESIS_HASH);

        // Compacting again (anchor now present) is a no-op that still
        // verifies.
        let report = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1)
            .expect("re-compact empty");
        assert_eq!(report.pruned_total, 0);
        assert_eq!(report.root_after, root);
    }
}
