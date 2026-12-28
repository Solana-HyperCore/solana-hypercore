#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial tests for the wire/auth/access/pipeline/persist path,
//! through the public API only.
//!
//! Every test attacks one admission or integrity rule and asserts the
//! rejection, plus no state change (state root and balances) wherever a
//! pipeline is involved: a forged, tampered, malformed, or escalated
//! transaction must never move lamports or charge a fee. Positive
//! controls are included where they prove the attack input was otherwise
//! well-formed, so a rejection cannot pass for the wrong reason.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::access::derive_sanitized_accesses;
use shc_core::auth::{authorize, sign_message, verify_signature};
use shc_core::persist::{
    Journal, Snapshot, decode_snapshot, encode_snapshot, read_journal, replay, snapshot_of,
};
use shc_core::pipeline::{Pipeline, PipelineReport, PipelineStatus};
use shc_core::state::{AccountState, State};
use shc_core::types::AccountId;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MAX_TRANSACTION_BYTES, MessageHeader, MessageVersion,
    SYSTEM_PROGRAM_ID, SanitizedMessage, SanitizedTransaction, encode_legacy_message,
    encode_transaction, encode_v0_message, resolve_accounts, sanitize_transaction,
    system_transfer_data,
};

// ---------- helpers ----------

const PAYER_SEED: u8 = 1;
const SOURCE_SEED: u8 = 2;
const ATTACKER_SEED: u8 = 3;

/// Plain (non-keypair) destination / lookup-table account ids.
const DEST: AccountId = [0xD1; 32];
const TABLE: AccountId = [0x7A; 32];
const BLOCKHASH: [u8; 32] = [0xB0; 32];

const PAYER_FUNDS: u64 = 10_000_000;
const SOURCE_FUNDS: u64 = 5_000_000;
const DEST_FUNDS: u64 = 1_000;
const AMOUNT: u64 = 250_000;
/// Base fee per signature charged by the pipeline.
const FEE: u64 = 5_000;

fn seed(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn pubkey(seed_byte: u8) -> AccountId {
    sign_message(&seed(seed_byte), b"hypercore-adversarial2-key").1
}

fn payer() -> AccountId {
    pubkey(PAYER_SEED)
}

fn source() -> AccountId {
    pubkey(SOURCE_SEED)
}

fn attacker() -> AccountId {
    pubkey(ATTACKER_SEED)
}

fn header(required: u8, readonly_signed: u8, readonly_unsigned: u8) -> MessageHeader {
    MessageHeader {
        num_required_signatures: required,
        num_readonly_signed_accounts: readonly_signed,
        num_readonly_unsigned_accounts: readonly_unsigned,
    }
}

fn ix(program_id_index: u8, account_indices: &[u8], data: Vec<u8>) -> CompiledInstruction {
    CompiledInstruction {
        program_id_index,
        account_indices: account_indices.to_vec(),
        data,
    }
}

fn transfer_ix(program: u8, from: u8, to: u8, lamports: u64) -> CompiledInstruction {
    ix(program, &[from, to], system_transfer_data(lamports))
}

/// Default static layout: payer (writable signer), destination (writable
/// unsigned), System Program (readonly unsigned) at indices 0, 1, 2.
fn default_keys() -> Vec<AccountId> {
    vec![payer(), DEST, SYSTEM_PROGRAM_ID]
}

fn transfer_message(amount: u64, blockhash: [u8; 32]) -> Vec<u8> {
    encode_legacy_message(
        &header(1, 0, 1),
        &default_keys(),
        &blockhash,
        &[transfer_ix(2, 0, 1, amount)],
    )
}

/// Sign `message` with each seed byte in order and wrap as a transaction.
fn sign_wire(message: &[u8], signer_seed_bytes: &[u8]) -> Vec<u8> {
    let signatures: Vec<[u8; 64]> = signer_seed_bytes
        .iter()
        .map(|&byte| sign_message(&seed(byte), message).0)
        .collect();
    encode_transaction(&signatures, message)
}

fn legacy_wire(
    header: MessageHeader,
    keys: &[AccountId],
    instructions: &[CompiledInstruction],
    signer_seed_bytes: &[u8],
) -> Vec<u8> {
    let message = encode_legacy_message(&header, keys, &BLOCKHASH, instructions);
    sign_wire(&message, signer_seed_bytes)
}

fn v0_wire(
    header: MessageHeader,
    keys: &[AccountId],
    instructions: &[CompiledInstruction],
    lookups: &[AddressLookup],
    signer_seed_bytes: &[u8],
) -> Vec<u8> {
    let message = encode_v0_message(&header, keys, &BLOCKHASH, instructions, lookups);
    sign_wire(&message, signer_seed_bytes)
}

/// A correctly signed payer -> DEST system transfer.
fn signed_transfer(amount: u64) -> Vec<u8> {
    signed_transfer_with_blockhash(amount, BLOCKHASH)
}

fn signed_transfer_with_blockhash(amount: u64, blockhash: [u8; 32]) -> Vec<u8> {
    sign_wire(&transfer_message(amount, blockhash), &[PAYER_SEED])
}

/// V0 transfer payer -> loaded destination: static keys are payer and the
/// System Program, the destination arrives through `TABLE` at loaded
/// index 2.
fn lookup_wire(writable_indices: Vec<u8>, readonly_indices: Vec<u8>) -> Vec<u8> {
    v0_wire(
        header(1, 0, 1),
        &[payer(), SYSTEM_PROGRAM_ID],
        &[transfer_ix(1, 0, 2, AMOUNT)],
        &[AddressLookup {
            account_key: TABLE,
            writable_indices,
            readonly_indices,
        }],
        &[PAYER_SEED],
    )
}

/// A manually constructed sanitized transaction, bypassing wire
/// sanitization so authorization rules can be attacked directly.
fn manual_tx(
    header: MessageHeader,
    keys: Vec<AccountId>,
    instructions: Vec<CompiledInstruction>,
    message_bytes: Vec<u8>,
    signatures: Vec<[u8; 64]>,
) -> SanitizedTransaction {
    SanitizedTransaction {
        wire_bytes: encode_transaction(&signatures, &message_bytes),
        message: SanitizedMessage {
            version: MessageVersion::Legacy,
            header,
            account_keys: keys,
            recent_blockhash: BLOCKHASH,
            instructions,
            address_lookups: Vec::new(),
            message_bytes,
        },
        signatures,
    }
}

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: SYSTEM_PROGRAM_ID,
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn funded_state() -> State {
    let mut state = State::new();
    state.insert(payer(), account(PAYER_FUNDS));
    state.insert(source(), account(SOURCE_FUNDS));
    state.insert(DEST, account(DEST_FUNDS));
    state
}

fn funded_pipeline() -> Pipeline {
    Pipeline::new(funded_state())
}

fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
    pipeline
        .engine()
        .state
        .get(id)
        .unwrap_or_else(|| panic!("account must exist in state"))
        .lamports
}

fn root(pipeline: &Pipeline) -> [u8; 32] {
    pipeline.engine().state.state_root()
}

fn statuses(report: &PipelineReport) -> Vec<PipelineStatus> {
    report
        .outcomes
        .iter()
        .map(|outcome| outcome.status)
        .collect()
}

/// Assert a one-transaction batch was rejected at admission with no fee,
/// and that root and every funded balance are exactly as before.
fn assert_rejected_no_change(pipeline: &mut Pipeline, wire_tx: Vec<u8>) {
    let root_before = root(pipeline);
    let payer_before = balance(pipeline, &payer());
    let source_before = balance(pipeline, &source());
    let dest_before = balance(pipeline, &DEST);

    let report = pipeline.process_batch(&[wire_tx], 1);

    assert_eq!(statuses(&report), vec![PipelineStatus::Rejected]);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert!(report.outcomes[0].error.is_some());
    assert_eq!(report.metrics.committed, 0);
    assert_eq!(report.state_root, root_before);
    assert_eq!(root(pipeline), root_before);
    assert_eq!(balance(pipeline, &payer()), payer_before);
    assert_eq!(balance(pipeline, &source()), source_before);
    assert_eq!(balance(pipeline, &DEST), dest_before);
}

/// Unique temp file that removes itself on drop, pass or fail.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-adversarial2-{}-{tag}-{n}.journal",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        TempFile { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------- positive control ----------

#[test]
fn valid_signed_transfer_commits_and_credits_once() {
    let wire = signed_transfer(AMOUNT);
    let sanitized = sanitize_transaction(&wire).expect("valid transfer sanitizes");
    assert!(verify_signature(
        &payer(),
        &sanitized.signatures[0],
        &sanitized.message.message_bytes
    ));
    let authorized = authorize(sanitized).expect("valid transfer authorizes");
    assert_eq!(authorized.signers(), &[payer()]);

    let mut pipeline = funded_pipeline();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(statuses(&report), vec![PipelineStatus::Committed]);
    assert_eq!(report.outcomes[0].fee_charged, FEE);
    assert_eq!(report.metrics.committed, 1);
    assert_eq!(balance(&pipeline, &payer()), PAYER_FUNDS - AMOUNT - FEE);
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS + AMOUNT);
    assert_eq!(balance(&pipeline, &source()), SOURCE_FUNDS);
}

// ---------- signature authorization ----------

#[test]
fn signature_tamper_rejected() {
    let valid = signed_transfer(AMOUNT);
    // Signature bytes occupy wire[1..65] (one-byte signature count first).
    for position in [0usize, 1, 32, 63] {
        let mut tampered = valid.clone();
        tampered[1 + position] ^= 0x01;
        // Structurally still a transaction; authorization must refuse it.
        let sanitized =
            sanitize_transaction(&tampered).expect("tampered signature still sanitizes");
        assert!(
            !verify_signature(
                &payer(),
                &sanitized.signatures[0],
                &sanitized.message.message_bytes
            ),
            "tamper at signature byte {position} must not verify"
        );
        assert!(
            authorize(sanitized).is_err(),
            "tamper at signature byte {position} must not authorize"
        );
    }
}

#[test]
fn signature_for_different_message_rejected() {
    let message = transfer_message(AMOUNT, BLOCKHASH);
    // Same signer, but the signature covers a different amount, and in
    // the second variant a different blockhash.
    for other_message in [
        transfer_message(AMOUNT + 1, BLOCKHASH),
        transfer_message(AMOUNT, [0xB1; 32]),
    ] {
        let (signature, _) = sign_message(&seed(PAYER_SEED), &other_message);
        assert!(verify_signature(&payer(), &signature, &other_message));
        assert!(!verify_signature(&payer(), &signature, &message));
        let wire = encode_transaction(&[signature], &message);
        let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
        assert!(authorize(sanitized).is_err());
    }
}

#[test]
fn zero_signature_rejected() {
    let message = transfer_message(AMOUNT, BLOCKHASH);
    assert!(!verify_signature(&payer(), &[0u8; 64], &message));
    let wire = encode_transaction(&[[0u8; 64]], &message);
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    assert!(authorize(sanitized).is_err());
}

#[test]
fn signer_spoof_by_non_signer_key_rejected() {
    let message = transfer_message(AMOUNT, BLOCKHASH);
    // The attacker signs the exact message, but the required signer slot
    // belongs to the payer. The signature is genuine for the wrong key.
    let (attacker_signature, _) = sign_message(&seed(ATTACKER_SEED), &message);
    assert!(verify_signature(&attacker(), &attacker_signature, &message));
    assert!(!verify_signature(&payer(), &attacker_signature, &message));

    let wire = encode_transaction(&[attacker_signature], &message);
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    assert!(authorize(sanitized).is_err());

    let mut pipeline = funded_pipeline();
    assert_rejected_no_change(&mut pipeline, wire);
}

#[test]
fn fee_payer_not_signer_manual_rejected() {
    // Hand-built message with zero required signatures: the fee payer
    // (first key) is not a signer at all. Wire sanitization would also
    // refuse this header; authorization must refuse it on its own.
    let hdr = header(0, 0, 1);
    let keys = default_keys();
    let instructions = vec![transfer_ix(2, 0, 1, AMOUNT)];
    let message = encode_legacy_message(&hdr, &keys, &BLOCKHASH, &instructions);
    let tx = manual_tx(hdr, keys, instructions, message, Vec::new());
    assert!(authorize(tx).is_err());
}

#[test]
fn duplicate_signer_keys_manual_rejected() {
    // The payer key appears twice among required signers, with a genuine
    // signature in both slots: one key must not count as two
    // authorizations.
    let hdr = header(2, 0, 1);
    let keys = vec![payer(), payer(), SYSTEM_PROGRAM_ID];
    let instructions = vec![transfer_ix(2, 0, 1, AMOUNT)];
    let message = encode_legacy_message(&hdr, &keys, &BLOCKHASH, &instructions);
    let (signature, _) = sign_message(&seed(PAYER_SEED), &message);
    assert!(verify_signature(&payer(), &signature, &message));
    let tx = manual_tx(hdr, keys, instructions, message, vec![signature, signature]);
    assert!(authorize(tx).is_err());
}

#[test]
fn missing_and_extra_signature_count_wire_rejected() {
    // Header requires two signers, only one signature is attached.
    let keys = vec![payer(), source(), DEST, SYSTEM_PROGRAM_ID];
    let message = encode_legacy_message(
        &header(2, 0, 1),
        &keys,
        &BLOCKHASH,
        &[transfer_ix(3, 0, 2, AMOUNT)],
    );
    let missing = sign_wire(&message, &[PAYER_SEED]);
    assert!(sanitize_transaction(&missing).is_err());

    // Header requires one signer, two signatures are attached.
    let extra = sign_wire(
        &transfer_message(AMOUNT, BLOCKHASH),
        &[PAYER_SEED, ATTACKER_SEED],
    );
    assert!(sanitize_transaction(&extra).is_err());

    // No signatures at all.
    let none = encode_transaction(&[], &transfer_message(AMOUNT, BLOCKHASH));
    assert!(sanitize_transaction(&none).is_err());
}

#[test]
fn missing_and_extra_signature_manual_authorize_rejected() {
    // Two required signers, one signature present.
    let hdr = header(2, 0, 1);
    let keys = vec![payer(), source(), DEST, SYSTEM_PROGRAM_ID];
    let instructions = vec![transfer_ix(3, 0, 2, AMOUNT)];
    let message = encode_legacy_message(&hdr, &keys, &BLOCKHASH, &instructions);
    let (signature, _) = sign_message(&seed(PAYER_SEED), &message);
    let tx = manual_tx(hdr, keys, instructions, message, vec![signature]);
    assert!(authorize(tx).is_err());

    // One required signer, an extra signature present.
    let hdr = header(1, 0, 1);
    let keys = default_keys();
    let instructions = vec![transfer_ix(2, 0, 1, AMOUNT)];
    let message = encode_legacy_message(&hdr, &keys, &BLOCKHASH, &instructions);
    let (signature, _) = sign_message(&seed(PAYER_SEED), &message);
    let tx = manual_tx(hdr, keys, instructions, message, vec![signature, signature]);
    assert!(authorize(tx).is_err());
}

// ---------- wire structure ----------

#[test]
fn account_index_255_rejected() {
    for account_indices in [&[0u8, 255][..], &[255u8, 1][..]] {
        let wire = legacy_wire(
            header(1, 0, 1),
            &default_keys(),
            &[ix(2, account_indices, system_transfer_data(AMOUNT))],
            &[PAYER_SEED],
        );
        assert!(
            sanitize_transaction(&wire).is_err(),
            "account indices {account_indices:?} must be rejected"
        );
    }
}

#[test]
fn program_index_overflow_rejected() {
    // 255 is far past the static keys; 3 is exactly one past the last
    // static key (indices 0..=2 exist).
    for program_id_index in [255u8, 3] {
        let wire = legacy_wire(
            header(1, 0, 1),
            &default_keys(),
            &[transfer_ix(program_id_index, 0, 1, AMOUNT)],
            &[PAYER_SEED],
        );
        assert!(
            sanitize_transaction(&wire).is_err(),
            "program index {program_id_index} must be rejected"
        );
    }
}

#[test]
fn instruction_account_index_equal_to_total_rejected() {
    // Legacy: 3 static accounts, index 3 is the first invalid index.
    let wire = legacy_wire(
        header(1, 0, 1),
        &default_keys(),
        &[transfer_ix(2, 0, 3, AMOUNT)],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());

    // V0: 2 static + 1 lookup-loaded = 3 total, index 3 is invalid even
    // though a lookup is present.
    let wire = v0_wire(
        header(1, 0, 1),
        &[payer(), SYSTEM_PROGRAM_ID],
        &[transfer_ix(1, 0, 3, AMOUNT)],
        &[AddressLookup {
            account_key: TABLE,
            writable_indices: vec![0],
            readonly_indices: Vec::new(),
        }],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());
}

#[test]
fn oversized_transaction_rejected_at_boundary() {
    assert_eq!(MAX_TRANSACTION_BYTES, 1232);
    // Instruction data sized so the whole transaction is exactly the
    // limit: accepted structurally. One more data byte: rejected.
    for (data_len, accepted) in [(1028usize, true), (1029, false)] {
        let wire = legacy_wire(
            header(1, 0, 1),
            &default_keys(),
            &[ix(2, &[0, 1], vec![0u8; data_len])],
            &[PAYER_SEED],
        );
        assert_eq!(wire.len(), MAX_TRANSACTION_BYTES + usize::from(!accepted));
        assert_eq!(
            sanitize_transaction(&wire).is_ok(),
            accepted,
            "data_len {data_len}"
        );
    }

    // A valid transfer padded past the limit is rejected on size alone.
    let mut padded = signed_transfer(AMOUNT);
    padded.resize(MAX_TRANSACTION_BYTES + 1, 0);
    assert!(sanitize_transaction(&padded).is_err());
}

#[test]
fn every_truncated_prefix_rejected() {
    let valid = signed_transfer(AMOUNT);
    for len in 0..valid.len() {
        assert!(
            sanitize_transaction(&valid[..len]).is_err(),
            "prefix of {len} bytes must be rejected, not panic or parse"
        );
    }
    assert!(sanitize_transaction(&valid).is_ok());
}

#[test]
fn trailing_bytes_rejected() {
    let valid = signed_transfer(AMOUNT);
    for extra in [vec![0u8], vec![0x80], vec![7u8; 64]] {
        let mut wire = valid.clone();
        wire.extend_from_slice(&extra);
        assert!(sanitize_transaction(&wire).is_err());
    }
}

#[test]
fn non_canonical_shortvec_rejected() {
    let valid = signed_transfer(AMOUNT);

    // Signature count 1 encoded in two bytes (0x81 0x00) instead of one.
    let mut wire = vec![0x81, 0x00];
    wire.extend_from_slice(&valid[1..]);
    assert!(sanitize_transaction(&wire).is_err());

    // Account-key count 3 encoded in two bytes. Layout guard: the count
    // byte sits after 1 count byte + 64 signature bytes + 3 header bytes.
    assert_eq!(valid[68], 3);
    let mut wire = valid[..68].to_vec();
    wire.extend_from_slice(&[0x83, 0x00]);
    wire.extend_from_slice(&valid[69..]);
    assert!(sanitize_transaction(&wire).is_err());

    // Instruction data length 12 encoded in two bytes (offset derived
    // from the same fixed layout; guarded before splicing).
    assert_eq!(valid[202], 12);
    let mut wire = valid[..202].to_vec();
    wire.extend_from_slice(&[0x8c, 0x00]);
    wire.extend_from_slice(&valid[203..]);
    assert!(sanitize_transaction(&wire).is_err());
}

#[test]
fn header_readonly_signed_equals_required_rejected() {
    // readonly_signed == required would make the fee payer readonly.
    let wire = legacy_wire(
        header(1, 1, 1),
        &default_keys(),
        &[transfer_ix(2, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());

    let keys = vec![payer(), source(), DEST, SYSTEM_PROGRAM_ID];
    let wire = legacy_wire(
        header(2, 2, 1),
        &keys,
        &[transfer_ix(3, 0, 2, AMOUNT)],
        &[PAYER_SEED, SOURCE_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());

    // readonly_signed greater than required is equally invalid.
    let wire = legacy_wire(
        header(1, 2, 1),
        &default_keys(),
        &[transfer_ix(2, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());
}

#[test]
fn duplicate_account_keys_rejected() {
    // Destination repeated in the unsigned keys.
    let keys = vec![payer(), DEST, DEST, SYSTEM_PROGRAM_ID];
    let wire = legacy_wire(
        header(1, 0, 1),
        &keys,
        &[transfer_ix(3, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());

    // Fee payer repeated as an unsigned key.
    let keys = vec![payer(), payer(), SYSTEM_PROGRAM_ID];
    let wire = legacy_wire(
        header(1, 0, 1),
        &keys,
        &[transfer_ix(2, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    assert!(sanitize_transaction(&wire).is_err());
}

#[test]
fn lookup_index_overlap_rejected() {
    // Same table index loaded both writable and readonly.
    assert!(sanitize_transaction(&lookup_wire(vec![0], vec![0])).is_err());
    // Same table index loaded twice as writable.
    assert!(sanitize_transaction(&lookup_wire(vec![0, 0], Vec::new())).is_err());
    // Control: the non-overlapping form sanitizes.
    assert!(sanitize_transaction(&lookup_wire(vec![0], Vec::new())).is_ok());
}

#[test]
fn lookup_unresolved_rejected_and_resolved_commits() {
    let wire = lookup_wire(vec![0], Vec::new());
    let sanitized = sanitize_transaction(&wire).expect("v0 lookup transfer sanitizes");
    assert!(
        resolve_accounts(&sanitized.message, &BTreeMap::new()).is_err(),
        "no table contents supplied must not resolve"
    );

    // Pipeline without the table: rejected, no fee, no state change.
    let mut pipeline = funded_pipeline();
    assert_rejected_no_change(&mut pipeline, wire.clone());

    // Same bytes with the table installed commit, proving the rejection
    // above was the unresolved lookup and nothing else.
    let mut pipeline =
        Pipeline::with_lookup_tables(funded_state(), BTreeMap::from([(TABLE, vec![DEST])]));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(statuses(&report), vec![PipelineStatus::Committed]);
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS + AMOUNT);
    assert_eq!(balance(&pipeline, &payer()), PAYER_FUNDS - AMOUNT - FEE);
}

#[test]
fn lookup_index_out_of_bounds_rejected() {
    // Table holds exactly one address; index 1 is one past the end and
    // 255 is far past it, in either the writable or readonly list.
    let tables = BTreeMap::from([(TABLE, vec![DEST])]);
    for wire in [
        lookup_wire(vec![1], Vec::new()),
        lookup_wire(vec![255], Vec::new()),
        lookup_wire(Vec::new(), vec![1]),
    ] {
        let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
        assert!(resolve_accounts(&sanitized.message, &tables).is_err());
    }
}

#[test]
fn too_many_accounts_rejected_at_boundary() {
    // 65 static keys exceed the 64 account-lock limit. 64 static keys
    // alone are 2048 bytes, so the 1232-byte packet cap rejects them
    // first; the exact-64 boundary is exercised via lookups below.
    for (key_count, accepted) in [(65u8, false), (64, false)] {
        let keys: Vec<AccountId> = (1..=key_count).map(|n| [n; 32]).collect();
        let message = encode_legacy_message(
            &header(1, 0, key_count - 1),
            &keys,
            &BLOCKHASH,
            &[transfer_ix(key_count - 1, 0, 1, AMOUNT)],
        );
        let wire = encode_transaction(&[[9u8; 64]], &message);
        assert_eq!(
            sanitize_transaction(&wire).is_ok(),
            accepted,
            "{key_count} static keys"
        );
    }

    // 3 static + 62 lookup-loaded = 65 total: rejected. 3 + 61 = 64:
    // accepted.
    for (loaded, accepted) in [(62u8, false), (61, true)] {
        let wire = v0_wire(
            header(1, 0, 1),
            &default_keys(),
            &[transfer_ix(2, 0, 1, AMOUNT)],
            &[AddressLookup {
                account_key: TABLE,
                writable_indices: (0..loaded).collect(),
                readonly_indices: Vec::new(),
            }],
            &[PAYER_SEED],
        );
        assert_eq!(
            sanitize_transaction(&wire).is_ok(),
            accepted,
            "{loaded} lookup-loaded accounts"
        );
    }
}

// ---------- writable escalation ----------

#[test]
fn readonly_destination_transfer_rejected_by_pipeline() {
    // Destination marked readonly unsigned (header readonly_unsigned = 2
    // covers destination and program). The signature is genuine; only
    // the writability escalation is wrong.
    let wire = legacy_wire(
        header(1, 0, 2),
        &default_keys(),
        &[transfer_ix(2, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    assert!(authorize(sanitized).is_ok(), "control: signature is valid");

    let mut pipeline = funded_pipeline();
    assert_rejected_no_change(&mut pipeline, wire);
}

#[test]
fn readonly_signer_source_rejected_by_pipeline() {
    // Source is a readonly signer (header: 2 required, 1 readonly
    // signed); it genuinely signs, but a readonly account cannot be
    // debited by the transfer.
    let keys = vec![payer(), source(), DEST, SYSTEM_PROGRAM_ID];
    let wire = legacy_wire(
        header(2, 1, 1),
        &keys,
        &[transfer_ix(3, 1, 2, AMOUNT)],
        &[PAYER_SEED, SOURCE_SEED],
    );
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    assert!(
        authorize(sanitized).is_ok(),
        "control: signatures are valid"
    );

    let mut pipeline = funded_pipeline();
    assert_rejected_no_change(&mut pipeline, wire);
}

#[test]
fn program_account_writable_marked_downgraded_to_read() {
    // Header marks every unsigned account writable, including the System
    // Program account. Access derivation must downgrade the program
    // account to a read lock: executing code is not a write.
    let wire = legacy_wire(
        header(1, 0, 0),
        &default_keys(),
        &[transfer_ix(2, 0, 1, AMOUNT)],
        &[PAYER_SEED],
    );
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    let resolved =
        resolve_accounts(&sanitized.message, &BTreeMap::new()).expect("static keys resolve");
    assert_eq!(resolved.writable, vec![true, true, true]);

    let derived = derive_sanitized_accesses(&sanitized, &resolved);
    assert_eq!(derived.programs, vec![SYSTEM_PROGRAM_ID]);
    assert_eq!(derived.signers, vec![payer()]);
    assert_eq!(derived.fee_payer, payer());
    assert!(derived.reads.contains(&SYSTEM_PROGRAM_ID));
    assert!(!derived.writes.contains(&SYSTEM_PROGRAM_ID));
    assert!(derived.writes.contains(&payer()));
    assert!(derived.writes.contains(&DEST));
    let program_access = derived
        .accesses
        .iter()
        .find(|access| access.account == SYSTEM_PROGRAM_ID)
        .expect("program account is locked");
    assert!(!program_access.writable);

    // Boundary: when the program account also appears as a writable
    // instruction account, the write is owed to that role and is kept.
    let wire = legacy_wire(
        header(1, 0, 0),
        &default_keys(),
        &[ix(2, &[0, 1, 2], system_transfer_data(AMOUNT))],
        &[PAYER_SEED],
    );
    let sanitized = sanitize_transaction(&wire).expect("wire is structurally valid");
    let resolved =
        resolve_accounts(&sanitized.message, &BTreeMap::new()).expect("static keys resolve");
    let derived = derive_sanitized_accesses(&sanitized, &resolved);
    assert!(derived.writes.contains(&SYSTEM_PROGRAM_ID));
    assert!(!derived.reads.contains(&SYSTEM_PROGRAM_ID));
}

// ---------- persistence integrity ----------

#[test]
fn journal_tamper_detected() {
    let temp = TempFile::new("journal-tamper");
    {
        let mut journal = Journal::open(temp.path()).expect("journal opens");
        journal
            .append_batch(0, &[signed_transfer(AMOUNT)], [0x42; 32])
            .expect("first append succeeds");
        journal
            .append_batch(1, &[signed_transfer(AMOUNT + 1)], [0x43; 32])
            .expect("second append succeeds");
        assert_eq!(journal.record_count(), 2);
    }
    let records = read_journal(temp.path()).expect("untampered journal reads");
    assert_eq!(records.len(), 2);

    let original = std::fs::read(temp.path()).expect("journal file readable");
    // Flip one byte in the payload, in the trailing record hash, and in
    // the record length prefix: every position must be detected.
    for position in [18usize, original.len() / 2, original.len() - 1, 0] {
        let mut tampered = original.clone();
        tampered[position] ^= 0xFF;
        std::fs::write(temp.path(), &tampered).expect("tampered journal written");
        assert!(
            read_journal(temp.path()).is_err(),
            "flip at byte {position} must be detected"
        );
        assert!(
            Journal::open(temp.path()).is_err(),
            "reopening tampered journal (byte {position}) must fail"
        );
    }

    std::fs::write(temp.path(), &original).expect("journal restored");
    assert_eq!(
        read_journal(temp.path())
            .expect("restored journal reads")
            .len(),
        2
    );
}

#[test]
fn snapshot_tamper_detected_at_every_byte() {
    let mut pipeline = funded_pipeline();
    let report = pipeline.process_batch(&[signed_transfer(AMOUNT)], 1);
    assert_eq!(statuses(&report), vec![PipelineStatus::Committed]);

    let snapshot: Snapshot = snapshot_of(&pipeline);
    let bytes = encode_snapshot(&snapshot);
    let decoded = decode_snapshot(&bytes).expect("untampered snapshot decodes");
    assert_eq!(decoded.state_root(), snapshot.state_root());
    assert_eq!(decoded.seen, snapshot.seen);
    assert_eq!(decoded.next_seq, snapshot.next_seq);

    for position in 0..bytes.len() {
        let mut tampered = bytes.clone();
        tampered[position] ^= 0xFF;
        assert!(
            decode_snapshot(&tampered).is_err(),
            "flip at snapshot byte {position} must be detected"
        );
    }
}

#[test]
fn replay_wrong_expected_root_rejected() {
    let tx = signed_transfer(AMOUNT);
    let mut pipeline = funded_pipeline();
    let snapshot_before = snapshot_of(&pipeline);
    let report = pipeline.process_batch(std::slice::from_ref(&tx), 1);
    assert_eq!(statuses(&report), vec![PipelineStatus::Committed]);
    let correct_root = report.state_root;
    let mut wrong_root = correct_root;
    wrong_root[0] ^= 0xFF;

    // Journal records a root the batch does not produce: replay refuses.
    let temp = TempFile::new("replay-wrong-root");
    {
        let mut journal = Journal::open(temp.path()).expect("journal opens");
        journal
            .append_batch(0, std::slice::from_ref(&tx), wrong_root)
            .expect("append succeeds");
    }
    let records = read_journal(temp.path()).expect("journal itself is intact");
    assert!(
        replay(snapshot_before.clone(), &records, BTreeMap::new(), 1).is_err(),
        "replay against a wrong expected root must fail"
    );

    // Control: the same journal shape with the correct root replays to
    // exactly that root and balance.
    let temp = TempFile::new("replay-correct-root");
    {
        let mut journal = Journal::open(temp.path()).expect("journal opens");
        journal
            .append_batch(0, std::slice::from_ref(&tx), correct_root)
            .expect("append succeeds");
    }
    let records = read_journal(temp.path()).expect("journal reads");
    let (replayed, replay_report) =
        replay(snapshot_before, &records, BTreeMap::new(), 1).expect("correct root replays");
    assert_eq!(replay_report.batches, 1);
    assert_eq!(replay_report.outcomes, 1);
    assert_eq!(replay_report.final_root, correct_root);
    assert_eq!(balance(&replayed, &DEST), DEST_FUNDS + AMOUNT);
}

// ---------- batch behaviour ----------

#[test]
fn duplicate_wire_transaction_no_double_commit() {
    let tx = signed_transfer(AMOUNT);
    let mut pipeline = funded_pipeline();

    // Same wire bytes twice in one batch: credited and charged once.
    let report = pipeline.process_batch(&[tx.clone(), tx.clone()], 1);
    assert_eq!(
        statuses(&report),
        vec![PipelineStatus::Committed, PipelineStatus::ExecutionFailed]
    );
    assert_eq!(report.metrics.committed, 1);
    assert_eq!(report.outcomes[1].fee_charged, 0);
    assert_eq!(balance(&pipeline, &payer()), PAYER_FUNDS - AMOUNT - FEE);
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS + AMOUNT);
    let root_after = root(&pipeline);
    assert_eq!(report.state_root, root_after);

    // Resubmitted in a later batch: still no second commit, no fee, and
    // the root does not move.
    let report = pipeline.process_batch(&[tx], 1);
    assert_eq!(statuses(&report), vec![PipelineStatus::ExecutionFailed]);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(report.state_root, root_after);
    assert_eq!(root(&pipeline), root_after);
    assert_eq!(balance(&pipeline, &payer()), PAYER_FUNDS - AMOUNT - FEE);
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS + AMOUNT);
}

#[test]
fn invalid_signature_batch_root_unchanged() {
    let message = transfer_message(AMOUNT, BLOCKHASH);
    let mut tampered = signed_transfer(AMOUNT + 7);
    tampered[10] ^= 0x01;
    let zero_signature = encode_transaction(&[[0u8; 64]], &message);
    let (attacker_signature, _) = sign_message(&seed(ATTACKER_SEED), &message);
    let spoofed = encode_transaction(&[attacker_signature], &message);

    let mut pipeline = funded_pipeline();
    let root_before = root(&pipeline);
    let report = pipeline.process_batch(&[tampered, zero_signature, spoofed], 1);

    assert_eq!(
        statuses(&report),
        vec![
            PipelineStatus::Rejected,
            PipelineStatus::Rejected,
            PipelineStatus::Rejected
        ]
    );
    assert!(report.outcomes.iter().all(|o| o.fee_charged == 0));
    assert_eq!(report.metrics.committed, 0);
    assert_eq!(report.metrics.rejected_auth, 3);
    assert_eq!(report.state_root, root_before);
    assert_eq!(root(&pipeline), root_before);
    assert_eq!(balance(&pipeline, &payer()), PAYER_FUNDS);
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS);
}

#[test]
fn mixed_batch_only_valid_commit() {
    const AMOUNT_2: u64 = 125_000;
    let valid_1 = signed_transfer(AMOUNT);
    let mut invalid_signature = signed_transfer(AMOUNT + 7);
    invalid_signature[10] ^= 0x01;
    let valid_2 = signed_transfer_with_blockhash(AMOUNT_2, [0xB1; 32]);
    let malformed = vec![0xFF, 0x01, 0x02];

    let mut pipeline = funded_pipeline();
    let report = pipeline.process_batch(&[valid_1, invalid_signature, valid_2, malformed], 1);

    assert_eq!(
        statuses(&report),
        vec![
            PipelineStatus::Committed,
            PipelineStatus::Rejected,
            PipelineStatus::Committed,
            PipelineStatus::Rejected
        ]
    );
    assert_eq!(report.metrics.committed, 2);
    assert_eq!(report.outcomes[0].fee_charged, FEE);
    assert_eq!(report.outcomes[1].fee_charged, 0);
    assert_eq!(report.outcomes[2].fee_charged, FEE);
    assert_eq!(report.outcomes[3].fee_charged, 0);
    // Only the two valid transfers moved lamports, each charged one fee.
    assert_eq!(
        balance(&pipeline, &payer()),
        PAYER_FUNDS - AMOUNT - AMOUNT_2 - 2 * FEE
    );
    assert_eq!(balance(&pipeline, &DEST), DEST_FUNDS + AMOUNT + AMOUNT_2);
    assert_eq!(balance(&pipeline, &source()), SOURCE_FUNDS);
}
