//! Real-socket multi-node runtime over localhost TCP.
//!
//! # Localhost simulation only — read this first
//!
//! This module is a **localhost simulation**. It opens real
//! `TcpListener`/`TcpStream` sockets bound to loopback addresses only
//! (non-loopback binds are rejected), but it is **not Solana gossip,
//! not Turbine, not Rotor/Alpenglow vote traffic, and not wire
//! compatible with any Solana client**. It speaks a small Hypercore
//! simulation protocol defined below, carries no signatures or
//! authentication (a handshake `node_id` is an unauthenticated claim),
//! runs no consensus or fork choice, contacts no validator, and makes
//! **no mainnet claim of any kind**. The state root is the same
//! non-cryptographic FNV-1a based commitment `cluster.rs` uses for
//! comparing simulated states; it is not a Solana bank hash and not
//! evidence about who produced a state.
//!
//! Purpose: move the behaviours prototyped in-process by
//! [`crate::cluster`] — batch distribution, state-diff sync,
//! duplicate/drop detection, identical-root verification — onto real
//! sockets with real framing, timeouts, malformed-input rejection and
//! bounded queues, so those failure modes can be tested locally
//! before any real networking design exists. Which fork is canonical
//! and who may produce a batch are decided elsewhere (see
//! `docs/ARCHITECTURE.md`); this runtime applies batches strictly
//! in `batch_id` order and reports gaps instead of reordering.
//!
//! # Shape
//!
//! * [`NodeRuntime::start`] spawns one runtime thread per node. The
//!   runtime thread is the only writer of node state, so state
//!   transitions are serial and deterministic for a given delivery
//!   order. Batches apply strictly in `batch_id` order; a batch ahead
//!   of a missing predecessor is buffered (bounded), never applied
//!   early, so a drop shows up as a visible gap.
//! * A listener thread accepts loopback connections (bounded count);
//!   one reader thread per connection performs the handshake, decodes
//!   frames, and forwards messages into a **bounded** inbound queue
//!   (`sync_channel`). A full queue drops and closes that connection
//!   and increments `queue_dropped` — backpressure is explicit and
//!   counted, never unbounded buffering.
//! * [`PeerConnection`] is the client side: connect + handshake with a
//!   claimed node id, send a batch or state diff and wait for its
//!   [`Ack`], query the peer's root/status, or fetch a retained state
//!   diff for resync. A distributor (a leader node or a test harness)
//!   fans out directly to each node; nodes do not relay/gossip.
//! * Every applied batch's state diff is retained (bounded) so a
//!   lagging peer can be healed with [`sync_missing_diffs`]: query
//!   the target's `next_batch`, fetch each missing diff from a source
//!   peer, deliver it, repeat until the target reaches the tip.
//! * [`verify_identical_roots`] queries every peer over the wire and
//!   reports whether all sit at the same height with the same root.
//!   That is a simulation consistency check, not finality.
//!
//! # Wire format
//!
//! Frame: `[u32 big-endian payload_len][payload]`, with
//! `payload_len <= max_frame_bytes <= MAX_FRAME_BYTES` (1 MiB hard
//! cap). A declared length above the cap is rejected from the header
//! alone, without reading the payload, and the connection is closed
//! (framing cannot be resynchronised after that). Payload:
//! `[version u8 = 1][kind u8][body]`, all integers big-endian, exact
//! consumption required — trailing bytes are malformed. Kinds:
//! `1 Hello{node_id}`, `2 HelloAck{node_id,next_batch,root}`,
//! `3 Batch`, `4 StateDiff`, `5 Ack{batch_id,outcome,next_batch,root}`,
//! `6 RootQuery`, `7 RootReport{...counters...}`,
//! `8 DiffQuery{batch_id}`, `9 DiffReport{batch_id,Option<diff>}`,
//! `10 Error{code,message}`, `11 Goodbye`.
//!
//! Batch body: `batch_id u64, tx_count u32, txs[]` where a tx is
//! `id[32], seq u64, from[32], to[32], lamports u64` (the
//! [`crate::cluster::SimTx`] fields). State-diff body:
//! `batch_id u64, producer u32, tx_ids, committed_tx_ids,
//! failed_tx_ids, duplicate_tx_ids` (each `count u32` + 32-byte ids),
//! `writes` (`count u32` + `account[32], balance u64, version u64`),
//! `root_after[32]`. Hard caps: [`MAX_TXS_PER_BATCH`] txs,
//! [`MAX_TX_IDS_PER_DIFF`] ids per list, [`MAX_WRITES_PER_DIFF`]
//! writes; counts are checked against both the cap and the remaining
//! payload before any allocation sized by them. A diff must classify
//! every tx id exactly once (`committed+failed+duplicate == tx_ids`)
//! and its writes must be strictly sorted by account, matching what
//! `cluster.rs` produces; anything else is malformed.
//!
//! The first frame on a connection must be `Hello`; anything else, a
//! duplicate claimed node id already connected, or a claim equal to
//! the server's own id is rejected and counted. Malformed frames
//! (bad version/kind, truncated fields, cap violations, trailing
//! bytes) are counted and the connection is closed after a
//! best-effort `Error` frame.
//!
//! # Duplicate / drop / divergence detection
//!
//! * Duplicate batch: `batch_id` already applied or already buffered
//!   is counted (`duplicate_batches`), acked as
//!   [`AckOutcome::Duplicate`], and never re-applied.
//! * Drop: a missing predecessor leaves successors buffered and
//!   `next_batch` stuck at the gap; [`NodeStatus::missing_batch`]
//!   names it. On the sender side, an ack that does not arrive within
//!   the configured timeout is a counted timeout in
//!   [`DistributionReport`] (suspected drop) and poisons that
//!   connection, since framing state is no longer trustworthy.
//! * Divergence: a state diff for the next batch is applied to a
//!   scratch copy first and committed only if the resulting root
//!   equals `root_after`; a mismatch is rejected, counted
//!   (`root_mismatches`), and does not advance the node, so a
//!   corrected diff can still be delivered. A buffered diff that
//!   mismatches when its turn comes stays buffered and stuck
//!   (counted once) — recovery then needs operator intervention;
//!   see the module gaps in the handoff report.
//! * Timeouts: connect, handshake, ack-wait and write timeouts are
//!   configured per connection; idle connections (no complete frame
//!   within `idle_timeout`) are closed and counted.
//!
//! Execution semantics deliberately mirror `cluster.rs`: a transfer
//! succeeds iff `from != to`, `lamports > 0`, the source balance
//! covers it, and the destination does not overflow; a tx id already
//! processed (committed or failed) is a duplicate and is never
//! executed again. The root encoding also mirrors `cluster.rs`, so a
//! net node's root for a given genesis + batch sequence equals the
//! in-process cluster's root for the same inputs. (The state machine
//! itself is duplicated here because `cluster::SimState` is private;
//! exposing it would let this module share one implementation.)
//!
//! The shred-like fragmentation/reassembly/repair section at the end
//! of this module models the shape of canonical shred/FEC/repair
//! locally (single XOR parity only, unauthenticated, no transport).
//! See `docs/ARCHITECTURE.md` for proven vs must-prove.
//!
//! No `unsafe` anywhere in this file. Std only.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::cluster::{
    AccountId, AccountWrite, BatchMessage, NodeId, SimTx, StateDiffMessage, StateRoot, TxId,
};

/// Label attached to every report this module produces.
pub const NET_SIMULATION_LABEL: &str = "localhost simulation only: real loopback sockets, not Solana gossip/Turbine, no consensus, no mainnet";

/// Wire protocol version byte.
pub const PROTOCOL_VERSION: u8 = 1;
/// Hard ceiling on one frame's payload, whatever the config says.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Hard cap on transactions in one batch message.
pub const MAX_TXS_PER_BATCH: usize = 4_096;
/// Hard cap on each tx-id list inside a state diff.
pub const MAX_TX_IDS_PER_DIFF: usize = 4_096;
/// Hard cap on account writes inside a state diff.
pub const MAX_WRITES_PER_DIFF: usize = 8_192;
/// Hard cap on the error-message string inside an `Error` frame.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 256;
/// Default bound on out-of-order batches buffered behind a gap.
pub const DEFAULT_MAX_BUFFERED_BATCHES: usize = 1_024;
/// Bound on retained state diffs kept for resync queries.
pub const MAX_RETAINED_DIFFS: usize = 1_024;
/// Hard caps on node configuration, so a caller cannot ask for
/// unbounded threads, queue memory, buffered batches, genesis
/// state, or a handshake/write deadline that pins a reader or
/// the runtime thread for an unbounded time. Values above these
/// are rejected at start, before any socket is bound.
pub const MAX_NODE_CONNECTIONS: usize = 1_024;
pub const MAX_INBOUND_QUEUE_CAP: usize = 65_536;
pub const MAX_BUFFERED_BATCHES_CAP: usize = 65_536;
pub const MAX_GENESIS_ACCOUNTS: usize = 1_048_576;
pub const MAX_NODE_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard cap on one peer-connection request/handshake timeout.
pub const MAX_PEER_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard caps on the accept/malformed flood gate: a caller
/// cannot configure an unbounded accept rate or a window that
/// effectively disables the gate. Defaults are generous loopback-
/// simulation values, not live-validator values: this runtime is
/// loopback-only and unauthenticated (see module docs), so the gate
/// bounds thread-spawn churn and malformed-connection floods on one
/// host; it is not a substitute for canonical QUIC admission.
pub const MAX_ACCEPT_WINDOW: Duration = Duration::from_secs(60);
pub const MIN_ACCEPT_WINDOW: Duration = Duration::from_millis(10);
pub const MAX_ACCEPTS_PER_WINDOW_CAP: usize = 65_536;
pub const MAX_MALFORMED_PER_WINDOW_CAP: usize = 65_536;
/// Bound on bytes one [`FrameDecoder`] retains: one maximum frame
/// plus its length header plus one read chunk. Excess poisons the
/// decoder (fail closed) instead of growing without bound.
pub const MAX_FRAME_DECODER_BUFFER_BYTES: usize = MAX_FRAME_BYTES + 4 + 8_192;

const KIND_HELLO: u8 = 1;
const KIND_HELLO_ACK: u8 = 2;
const KIND_BATCH: u8 = 3;
const KIND_STATE_DIFF: u8 = 4;
const KIND_ACK: u8 = 5;
const KIND_ROOT_QUERY: u8 = 6;
const KIND_ROOT_REPORT: u8 = 7;
const KIND_DIFF_QUERY: u8 = 8;
const KIND_DIFF_REPORT: u8 = 9;
const KIND_ERROR: u8 = 10;
const KIND_GOODBYE: u8 = 11;

/// Error codes carried by `Error` frames.
pub mod error_code {
    pub const MALFORMED: u8 = 1;
    pub const OVERSIZED: u8 = 2;
    pub const HANDSHAKE_REQUIRED: u8 = 3;
    pub const DUPLICATE_PEER: u8 = 4;
    pub const QUEUE_FULL: u8 = 5;
    pub const PROTOCOL: u8 = 6;
    pub const IDLE_TIMEOUT: u8 = 7;
    pub const TOO_MANY_CONNECTIONS: u8 = 8;
}

/// What a node did with one delivered batch/diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckOutcome {
    /// Applied (possibly draining buffered successors behind it).
    Applied,
    /// Buffered behind a missing predecessor; not yet applied.
    Buffered,
    /// Already applied or already buffered; counted, not re-applied.
    Duplicate,
    /// State diff whose `root_after` did not match; not applied.
    RejectedRootMismatch,
    /// Out-of-order buffer is full; not buffered.
    RejectedBufferFull,
    /// Gap to `next_batch` exceeds the buffer bound; not buffered.
    RejectedGapTooLarge,
    /// Diff failed producer/partition/transition
    /// validation; not applied.
    RejectedInvalid,
}

impl AckOutcome {
    fn code(self) -> u8 {
        match self {
            AckOutcome::Applied => 0,
            AckOutcome::Buffered => 1,
            AckOutcome::Duplicate => 2,
            AckOutcome::RejectedRootMismatch => 3,
            AckOutcome::RejectedBufferFull => 4,
            AckOutcome::RejectedGapTooLarge => 5,
            AckOutcome::RejectedInvalid => 6,
        }
    }

    fn from_code(code: u8) -> Result<Self, NetError> {
        Ok(match code {
            0 => AckOutcome::Applied,
            1 => AckOutcome::Buffered,
            2 => AckOutcome::Duplicate,
            3 => AckOutcome::RejectedRootMismatch,
            4 => AckOutcome::RejectedBufferFull,
            5 => AckOutcome::RejectedGapTooLarge,
            6 => AckOutcome::RejectedInvalid,
            other => return Err(malformed(format!("unknown ack outcome {other}"))),
        })
    }
}

/// Acknowledgement for one batch/diff delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub batch_id: u64,
    pub outcome: AckOutcome,
    /// Node's next expected batch after processing this delivery.
    pub next_batch: u64,
    /// Node's root after processing this delivery.
    pub root: StateRoot,
}

/// Point-in-time view of one node, over the wire (`RootReport`) or
/// from the local handle ([`NodeHandle::status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub label: &'static str,
    pub node_id: NodeId,
    /// Next batch the node may apply; equals batches applied so far.
    pub next_batch: u64,
    pub applied_batches: u64,
    pub buffered_batches: usize,
    /// The gap batch, when successors are buffered behind it.
    pub missing_batch: Option<u64>,
    pub root: StateRoot,
    pub committed_txs: u64,
    pub failed_txs: u64,
    /// Tx ids rejected as already-processed during execution.
    pub duplicate_txs: u64,
    /// Whole-batch duplicate deliveries detected (never re-applied).
    pub duplicate_batches: u64,
    pub root_mismatches: u64,
    pub protocol_errors: u64,
    pub malformed_frames: u64,
    pub oversized_frames: u64,
    pub handshake_rejected: u64,
    pub queue_dropped: u64,
    pub connections_accepted: u64,
    pub connections_rejected: u64,
    pub idle_timeouts: u64,
    pub connected_peers: usize,
    pub retained_diffs: usize,
}

/// One protocol message. See module docs for the wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetMessage {
    Hello {
        node_id: NodeId,
    },
    HelloAck {
        node_id: NodeId,
        next_batch: u64,
        root: StateRoot,
    },
    Batch(BatchMessage),
    StateDiff(StateDiffMessage),
    Ack(Ack),
    RootQuery,
    RootReport(Box<NodeStatus>),
    DiffQuery {
        batch_id: u64,
    },
    DiffReport {
        batch_id: u64,
        diff: Option<StateDiffMessage>,
    },
    Error {
        code: u8,
        message: String,
    },
    Goodbye,
}

#[derive(Debug)]
pub enum NetError {
    /// Bind address is not loopback; this simulation never leaves
    /// the local host.
    NonLoopbackBind(SocketAddr),
    InvalidConfig(&'static str),
    DuplicateGenesisAccount(AccountId),
    /// Declared (or to-be-sent) payload exceeds the frame cap.
    OversizedFrame {
        declared: usize,
        cap: usize,
    },
    Malformed(String),
    /// A configured deadline expired (connect/handshake/ack/write).
    Timeout {
        operation: &'static str,
    },
    UnexpectedEof,
    /// The peer sent an `Error` frame.
    PeerError {
        code: u8,
        message: String,
    },
    /// The peer sent a well-formed frame of the wrong kind/shape.
    Protocol(String),
    /// Connection previously errored/timed out; framing state is
    /// untrustworthy, reconnect instead of reusing it.
    BrokenConnection,
    /// Source peer no longer retains the requested diff.
    DiffNotRetained(u64),
    Io(io::Error),
}

impl NetError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, NetError::Timeout { .. })
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::NonLoopbackBind(addr) => {
                write!(
                    f,
                    "refusing non-loopback bind {addr}: localhost simulation only"
                )
            }
            NetError::InvalidConfig(what) => write!(f, "invalid config: {what}"),
            NetError::DuplicateGenesisAccount(_) => {
                write!(f, "duplicate account in genesis balances")
            }
            NetError::OversizedFrame { declared, cap } => {
                write!(f, "frame payload {declared} bytes exceeds cap {cap}")
            }
            NetError::Malformed(why) => write!(f, "malformed frame: {why}"),
            NetError::Timeout { operation } => write!(f, "timeout during {operation}"),
            NetError::UnexpectedEof => write!(f, "connection closed unexpectedly"),
            NetError::PeerError { code, message } => {
                write!(f, "peer error {code}: {message}")
            }
            NetError::Protocol(why) => write!(f, "protocol error: {why}"),
            NetError::BrokenConnection => write!(f, "connection is broken; reconnect"),
            NetError::DiffNotRetained(batch_id) => {
                write!(f, "peer does not retain diff for batch {batch_id}")
            }
            NetError::Io(err) => write!(f, "io error: {err}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                NetError::Timeout { operation: "io" }
            }
            io::ErrorKind::UnexpectedEof => NetError::UnexpectedEof,
            _ => NetError::Io(err),
        }
    }
}

fn malformed(why: String) -> NetError {
    NetError::Malformed(why)
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    fn new(kind: u8) -> Self {
        Self {
            buf: vec![PROTOCOL_VERSION, kind],
        }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes32(&mut self, v: &[u8; 32]) {
        self.buf.extend_from_slice(v);
    }
    fn tx(&mut self, tx: &SimTx) {
        self.bytes32(&tx.id);
        self.u64(tx.seq);
        self.bytes32(&tx.from);
        self.bytes32(&tx.to);
        self.u64(tx.lamports);
    }
    fn id_list(&mut self, ids: &[TxId]) {
        self.u32(ids.len() as u32);
        for id in ids {
            self.bytes32(id);
        }
    }
    fn diff_body(&mut self, diff: &StateDiffMessage) {
        self.u64(diff.batch_id);
        self.u32(diff.producer);
        self.id_list(&diff.tx_ids);
        self.id_list(&diff.committed_tx_ids);
        self.id_list(&diff.failed_tx_ids);
        self.id_list(&diff.duplicate_tx_ids);
        self.u32(diff.writes.len() as u32);
        for write in &diff.writes {
            self.bytes32(&write.account);
            self.u64(write.balance);
            self.u64(write.version);
        }
        self.bytes32(&diff.root_after);
    }
}

fn encode_payload(msg: &NetMessage) -> Result<Vec<u8>, NetError> {
    let enc = match msg {
        NetMessage::Hello { node_id } => {
            let mut e = Encoder::new(KIND_HELLO);
            e.u32(*node_id);
            e
        }
        NetMessage::HelloAck {
            node_id,
            next_batch,
            root,
        } => {
            let mut e = Encoder::new(KIND_HELLO_ACK);
            e.u32(*node_id);
            e.u64(*next_batch);
            e.bytes32(root);
            e
        }
        NetMessage::Batch(batch) => {
            if batch.txs.is_empty() || batch.txs.len() > MAX_TXS_PER_BATCH {
                return Err(malformed(format!(
                    "batch tx count {} outside 1..={MAX_TXS_PER_BATCH}",
                    batch.txs.len()
                )));
            }
            let mut e = Encoder::new(KIND_BATCH);
            e.u64(batch.batch_id);
            e.u32(batch.txs.len() as u32);
            for tx in &batch.txs {
                e.tx(tx);
            }
            e
        }
        NetMessage::StateDiff(diff) => {
            validate_diff_shape(diff)?;
            let mut e = Encoder::new(KIND_STATE_DIFF);
            e.diff_body(diff);
            e
        }
        NetMessage::Ack(ack) => {
            let mut e = Encoder::new(KIND_ACK);
            e.u64(ack.batch_id);
            e.u8(ack.outcome.code());
            e.u64(ack.next_batch);
            e.bytes32(&ack.root);
            e
        }
        NetMessage::RootQuery => Encoder::new(KIND_ROOT_QUERY),
        NetMessage::RootReport(status) => {
            let mut e = Encoder::new(KIND_ROOT_REPORT);
            e.u32(status.node_id);
            e.u64(status.next_batch);
            e.u64(status.applied_batches);
            e.u64(status.buffered_batches as u64);
            match status.missing_batch {
                Some(batch_id) => {
                    e.u8(1);
                    e.u64(batch_id);
                }
                None => e.u8(0),
            }
            e.bytes32(&status.root);
            e.u64(status.committed_txs);
            e.u64(status.failed_txs);
            e.u64(status.duplicate_txs);
            e.u64(status.duplicate_batches);
            e.u64(status.root_mismatches);
            e.u64(status.protocol_errors);
            e.u64(status.malformed_frames);
            e.u64(status.oversized_frames);
            e.u64(status.handshake_rejected);
            e.u64(status.queue_dropped);
            e.u64(status.connections_accepted);
            e.u64(status.connections_rejected);
            e.u64(status.idle_timeouts);
            e.u64(status.connected_peers as u64);
            e.u64(status.retained_diffs as u64);
            e
        }
        NetMessage::DiffQuery { batch_id } => {
            let mut e = Encoder::new(KIND_DIFF_QUERY);
            e.u64(*batch_id);
            e
        }
        NetMessage::DiffReport { batch_id, diff } => {
            let mut e = Encoder::new(KIND_DIFF_REPORT);
            e.u64(*batch_id);
            match diff {
                Some(diff) => {
                    validate_diff_shape(diff)?;
                    e.u8(1);
                    e.diff_body(diff);
                }
                None => e.u8(0),
            }
            e
        }
        NetMessage::Error { code, message } => {
            let mut e = Encoder::new(KIND_ERROR);
            e.u8(*code);
            let bytes = message.as_bytes();
            // Truncate on char boundary.
            let mut take = bytes.len().min(MAX_ERROR_MESSAGE_BYTES);
            while take > 0 && !message.is_char_boundary(take) {
                take -= 1;
            }
            e.buf.extend_from_slice(&(take as u16).to_be_bytes());
            e.buf.extend_from_slice(&bytes[..take]);
            e
        }
        NetMessage::Goodbye => Encoder::new(KIND_GOODBYE),
    };
    Ok(enc.buf)
}

/// Shape rules every state diff must satisfy, on encode and decode.
fn validate_diff_shape(diff: &StateDiffMessage) -> Result<(), NetError> {
    if diff.tx_ids.is_empty() || diff.tx_ids.len() > MAX_TX_IDS_PER_DIFF {
        return Err(malformed(format!(
            "diff tx_ids count {} outside 1..={MAX_TX_IDS_PER_DIFF}",
            diff.tx_ids.len()
        )));
    }
    for (name, list) in [
        ("committed", &diff.committed_tx_ids),
        ("failed", &diff.failed_tx_ids),
        ("duplicate", &diff.duplicate_tx_ids),
    ] {
        if list.len() > MAX_TX_IDS_PER_DIFF {
            return Err(malformed(format!(
                "diff {name} count {} exceeds cap {MAX_TX_IDS_PER_DIFF}",
                list.len()
            )));
        }
    }
    let classified =
        diff.committed_tx_ids.len() + diff.failed_tx_ids.len() + diff.duplicate_tx_ids.len();
    if classified != diff.tx_ids.len() {
        return Err(malformed(format!(
            "diff classifies {classified} txs but lists {} tx_ids",
            diff.tx_ids.len()
        )));
    }
    if diff.writes.len() > MAX_WRITES_PER_DIFF {
        return Err(malformed(format!(
            "diff writes count {} exceeds cap {MAX_WRITES_PER_DIFF}",
            diff.writes.len()
        )));
    }
    if diff
        .writes
        .windows(2)
        .any(|pair| pair[0].account >= pair[1].account)
    {
        return Err(malformed(
            "diff writes not strictly sorted by account".to_string(),
        ));
    }
    Ok(())
}

/// Encodes one framed message, enforcing the hard frame cap.
pub fn encode_frame(msg: &NetMessage) -> Result<Vec<u8>, NetError> {
    encode_frame_with_cap(msg, MAX_FRAME_BYTES)
}

/// Encodes one framed message, enforcing `cap` (itself clamped to
/// the hard [`MAX_FRAME_BYTES`] ceiling).
pub fn encode_frame_with_cap(msg: &NetMessage, cap: usize) -> Result<Vec<u8>, NetError> {
    let cap = cap.min(MAX_FRAME_BYTES);
    let payload = encode_payload(msg)?;
    if payload.len() > cap {
        return Err(NetError::OversizedFrame {
            declared: payload.len(),
            cap,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], NetError> {
        if self.remaining() < n {
            return Err(malformed(format!(
                "truncated field: need {n} bytes, have {}",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, NetError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, NetError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, NetError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, NetError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes32(&mut self) -> Result<[u8; 32], NetError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    /// Reads a count and checks it against a hard cap and the bytes
    /// actually remaining, before any allocation sized by it.
    fn count(&mut self, cap: usize, item_bytes: usize, what: &str) -> Result<usize, NetError> {
        let count = self.u32()? as usize;
        if count > cap {
            return Err(malformed(format!("{what} count {count} exceeds cap {cap}")));
        }
        if count.saturating_mul(item_bytes) > self.remaining() {
            return Err(malformed(format!(
                "{what} count {count} exceeds remaining payload"
            )));
        }
        Ok(count)
    }
    fn tx(&mut self) -> Result<SimTx, NetError> {
        Ok(SimTx {
            id: self.bytes32()?,
            seq: self.u64()?,
            from: self.bytes32()?,
            to: self.bytes32()?,
            lamports: self.u64()?,
        })
    }
    fn id_list(&mut self, what: &str) -> Result<Vec<TxId>, NetError> {
        let count = self.count(MAX_TX_IDS_PER_DIFF, 32, what)?;
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(self.bytes32()?);
        }
        Ok(ids)
    }
    fn diff_body(&mut self) -> Result<StateDiffMessage, NetError> {
        let batch_id = self.u64()?;
        let producer = self.u32()?;
        let tx_ids = self.id_list("diff tx_ids")?;
        let committed_tx_ids = self.id_list("diff committed")?;
        let failed_tx_ids = self.id_list("diff failed")?;
        let duplicate_tx_ids = self.id_list("diff duplicate")?;
        let write_count = self.count(MAX_WRITES_PER_DIFF, 48, "diff writes")?;
        let mut writes = Vec::with_capacity(write_count);
        for _ in 0..write_count {
            writes.push(AccountWrite {
                account: self.bytes32()?,
                balance: self.u64()?,
                version: self.u64()?,
            });
        }
        let root_after = self.bytes32()?;
        let diff = StateDiffMessage {
            batch_id,
            producer,
            tx_ids,
            committed_tx_ids,
            failed_tx_ids,
            duplicate_tx_ids,
            writes,
            root_after,
        };
        validate_diff_shape(&diff)?;
        Ok(diff)
    }
    fn finish(self) -> Result<(), NetError> {
        if self.remaining() != 0 {
            return Err(malformed(format!(
                "{} trailing bytes after message",
                self.remaining()
            )));
        }
        Ok(())
    }
}

/// Decodes one frame payload (without the length prefix).
pub fn decode_payload(payload: &[u8]) -> Result<NetMessage, NetError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetError::OversizedFrame {
            declared: payload.len(),
            cap: MAX_FRAME_BYTES,
        });
    }
    let mut d = Decoder::new(payload);
    let version = d.u8()?;
    if version != PROTOCOL_VERSION {
        return Err(malformed(format!("unknown protocol version {version}")));
    }
    let kind = d.u8()?;
    let msg = match kind {
        KIND_HELLO => NetMessage::Hello { node_id: d.u32()? },
        KIND_HELLO_ACK => NetMessage::HelloAck {
            node_id: d.u32()?,
            next_batch: d.u64()?,
            root: d.bytes32()?,
        },
        KIND_BATCH => {
            let batch_id = d.u64()?;
            let count = d.count(MAX_TXS_PER_BATCH, 112, "batch txs")?;
            if count == 0 {
                return Err(malformed("empty batch".to_string()));
            }
            let mut txs = Vec::with_capacity(count);
            for _ in 0..count {
                txs.push(d.tx()?);
            }
            NetMessage::Batch(BatchMessage { batch_id, txs })
        }
        KIND_STATE_DIFF => NetMessage::StateDiff(d.diff_body()?),
        KIND_ACK => NetMessage::Ack(Ack {
            batch_id: d.u64()?,
            outcome: AckOutcome::from_code(d.u8()?)?,
            next_batch: d.u64()?,
            root: d.bytes32()?,
        }),
        KIND_ROOT_QUERY => NetMessage::RootQuery,
        KIND_ROOT_REPORT => {
            let node_id = d.u32()?;
            let next_batch = d.u64()?;
            let applied_batches = d.u64()?;
            let buffered_batches = d.u64()? as usize;
            let missing_batch = match d.u8()? {
                0 => None,
                1 => Some(d.u64()?),
                other => return Err(malformed(format!("bad missing flag {other}"))),
            };
            let root = d.bytes32()?;
            let status = NodeStatus {
                label: NET_SIMULATION_LABEL,
                node_id,
                next_batch,
                applied_batches,
                buffered_batches,
                missing_batch,
                root,
                committed_txs: d.u64()?,
                failed_txs: d.u64()?,
                duplicate_txs: d.u64()?,
                duplicate_batches: d.u64()?,
                root_mismatches: d.u64()?,
                protocol_errors: d.u64()?,
                malformed_frames: d.u64()?,
                oversized_frames: d.u64()?,
                handshake_rejected: d.u64()?,
                queue_dropped: d.u64()?,
                connections_accepted: d.u64()?,
                connections_rejected: d.u64()?,
                idle_timeouts: d.u64()?,
                connected_peers: d.u64()? as usize,
                retained_diffs: d.u64()? as usize,
            };
            NetMessage::RootReport(Box::new(status))
        }
        KIND_DIFF_QUERY => NetMessage::DiffQuery { batch_id: d.u64()? },
        KIND_DIFF_REPORT => {
            let batch_id = d.u64()?;
            let diff = match d.u8()? {
                0 => None,
                1 => Some(d.diff_body()?),
                other => return Err(malformed(format!("bad diff-present flag {other}"))),
            };
            if let Some(diff) = &diff
                && diff.batch_id != batch_id
            {
                return Err(malformed(
                    "diff report batch_id does not match diff".to_string(),
                ));
            }
            NetMessage::DiffReport { batch_id, diff }
        }
        KIND_ERROR => {
            let code = d.u8()?;
            let len = d.u16()? as usize;
            if len > MAX_ERROR_MESSAGE_BYTES {
                return Err(malformed(format!(
                    "error message {len} bytes exceeds cap {MAX_ERROR_MESSAGE_BYTES}"
                )));
            }
            let bytes = d.take(len)?;
            let message = String::from_utf8(bytes.to_vec())
                .map_err(|_| malformed("error message is not utf-8".to_string()))?;
            NetMessage::Error { code, message }
        }
        KIND_GOODBYE => NetMessage::Goodbye,
        other => return Err(malformed(format!("unknown message kind {other}"))),
    };
    d.finish()?;
    Ok(msg)
}

/// Incremental frame decoder: feed bytes as they arrive, pull out
/// complete messages. Partial frames are retained across calls, so a
/// read timeout mid-frame loses nothing. The internal buffer is
/// bounded by the frame cap plus one read chunk: an oversized
/// declared length is rejected as soon as its 4-byte header lands.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Set when a push would exceed the buffer bound. The excess
    /// is not silently dropped (that would desynchronise framing
    /// and could let a later byte sequence parse as a fresh
    /// frame); the decoder is poisoned and every later
    /// [`FrameDecoder::try_next`] fails closed.
    overflowed: bool,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        // Enforce buffer bound inside push (frame cap + header
        // + one chunk); excess poisons the decoder (fail closed in
        // try_next) instead of being silently truncated.
        let limit = MAX_FRAME_DECODER_BUFFER_BYTES;
        let room = limit.saturating_sub(self.buf.len());
        if bytes.len() > room {
            self.overflowed = true;
        }
        self.buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Whether a push exceeded the buffer bound and poisoned
    /// this decoder. A poisoned decoder never yields a message.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }

    /// `Ok(None)` = need more bytes. On `Err` the stream is
    /// untrustworthy and the connection must be closed.
    pub fn try_next(&mut self, cap: usize) -> Result<Option<NetMessage>, NetError> {
        if self.overflowed {
            return Err(malformed(
                "frame decoder buffer overflow: stream desynchronised".to_string(),
            ));
        }
        let cap = cap.min(MAX_FRAME_BYTES);
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let declared = u32::from_be_bytes(self.buf[..4].try_into().unwrap()) as usize;
        if declared > cap {
            return Err(NetError::OversizedFrame { declared, cap });
        }
        if declared < 2 {
            return Err(malformed(format!(
                "frame payload {declared} bytes is too short"
            )));
        }
        if self.buf.len() < 4 + declared {
            return Ok(None);
        }
        let rest = self.buf.split_off(4 + declared);
        let payload: Vec<u8> = self.buf[4..].to_vec();
        self.buf = rest;
        Ok(Some(decode_payload(&payload)?))
    }
}

fn write_frame(stream: &mut TcpStream, msg: &NetMessage, cap: usize) -> Result<(), NetError> {
    let frame = encode_frame_with_cap(msg, cap)?;
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

fn write_error_best_effort(stream: &TcpStream, code: u8, message: &str) {
    if let Ok(mut clone) = stream.try_clone() {
        let _ = write_frame(
            &mut clone,
            &NetMessage::Error {
                code,
                message: message.to_string(),
            },
            MAX_FRAME_BYTES,
        );
    }
}

// ---------------------------------------------------------------------------
// Simulated state (mirrors cluster.rs semantics and root encoding)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AccountSim {
    balance: u64,
    version: u64,
}

#[derive(Debug, Clone, Default)]
struct LocalState {
    accounts: BTreeMap<AccountId, AccountSim>,
    seen: BTreeSet<TxId>,
    root_cache: std::cell::Cell<Option<StateRoot>>,
}

struct BatchOutcome {
    committed: Vec<TxId>,
    failed: Vec<TxId>,
    duplicates: Vec<TxId>,
    writes: Vec<AccountWrite>,
}

impl LocalState {
    fn root(&self) -> StateRoot {
        if let Some(cached) = self.root_cache.get() {
            return cached;
        }
        // Identical encoding to cluster.rs `SimState::root`, so roots
        // are comparable across the in-process and socket simulations.
        let mut buf = Vec::with_capacity(32 + self.accounts.len() * 48);
        buf.extend_from_slice(b"shc-cluster-sim-root-v2");
        buf.extend_from_slice(&(self.accounts.len() as u64).to_le_bytes());
        for (account, state) in &self.accounts {
            buf.extend_from_slice(account);
            buf.extend_from_slice(&state.balance.to_le_bytes());
            buf.extend_from_slice(&state.version.to_le_bytes());
        }
        let root = crate::hash::sha256(&buf);
        self.root_cache.set(Some(root));
        root
    }

    fn balance(&self, account: &AccountId) -> u64 {
        self.accounts.get(account).map_or(0, |a| a.balance)
    }

    fn execute_batch(&mut self, txs: &[SimTx]) -> BatchOutcome {
        self.root_cache.set(None);
        let mut outcome = BatchOutcome {
            committed: Vec::new(),
            failed: Vec::new(),
            duplicates: Vec::new(),
            writes: Vec::new(),
        };
        let mut touched: BTreeSet<AccountId> = BTreeSet::new();
        for tx in txs {
            if !self.seen.insert(tx.id) {
                outcome.duplicates.push(tx.id);
                continue;
            }
            let ok = tx.from != tx.to
                && tx.lamports > 0
                && self.balance(&tx.from) >= tx.lamports
                && self.balance(&tx.to).checked_add(tx.lamports).is_some();
            if !ok {
                outcome.failed.push(tx.id);
                continue;
            }
            let from = self.accounts.entry(tx.from).or_default();
            from.balance -= tx.lamports;
            from.version += 1;
            let to = self.accounts.entry(tx.to).or_default();
            to.balance += tx.lamports;
            to.version += 1;
            touched.insert(tx.from);
            touched.insert(tx.to);
            outcome.committed.push(tx.id);
        }
        outcome.writes = touched
            .into_iter()
            .map(|account| {
                let state = self.accounts[&account];
                AccountWrite {
                    account,
                    balance: state.balance,
                    version: state.version,
                }
            })
            .collect();
        outcome
    }

    fn apply_diff(&mut self, diff: &StateDiffMessage) {
        self.root_cache.set(None);
        for write in &diff.writes {
            self.accounts.insert(
                write.account,
                AccountSim {
                    balance: write.balance,
                    version: write.version,
                },
            );
        }
        for id in diff
            .committed_tx_ids
            .iter()
            .chain(diff.failed_tx_ids.iter())
        {
            self.seen.insert(*id);
        }
    }
}

/// A diff is accepted only if it is an exact,
/// conserving state transition: tx partition is an exact
/// multiset split consistent with the seen set, writes are
/// sorted/unique, bounded by committed count, version deltas
/// are 1..=committed, and total balance is conserved. Root
/// equality is checked separately on a scratch copy. This
/// stops forged balance creation even with a matching root
/// for the forged state.
fn diff_transition_valid(
    accounts: &BTreeMap<AccountId, AccountSim>,
    seen: &BTreeSet<TxId>,
    diff: &StateDiffMessage,
) -> bool {
    if diff.tx_ids.len() > 100_000
        || diff.committed_tx_ids.len() + diff.failed_tx_ids.len() + diff.duplicate_tx_ids.len()
            != diff.tx_ids.len()
        || diff.writes.len() > 2 * diff.committed_tx_ids.len()
        || (diff.committed_tx_ids.is_empty() && !diff.writes.is_empty())
    {
        return false;
    }
    let mut counts: BTreeMap<TxId, [usize; 4]> = BTreeMap::new();
    for id in &diff.tx_ids {
        counts.entry(*id).or_default()[0] += 1;
    }
    for id in &diff.committed_tx_ids {
        counts.entry(*id).or_default()[1] += 1;
    }
    for id in &diff.failed_tx_ids {
        counts.entry(*id).or_default()[2] += 1;
    }
    for id in &diff.duplicate_tx_ids {
        counts.entry(*id).or_default()[3] += 1;
    }
    for (id, [tx, committed, failed, duplicate]) in &counts {
        let ok = if seen.contains(id) {
            *committed == 0 && *failed == 0 && *duplicate == *tx
        } else {
            committed + failed == 1 && *duplicate + 1 == *tx
        };
        if !ok {
            return false;
        }
    }
    let mut balance_delta: i128 = 0;
    let mut previous: Option<AccountId> = None;
    for write in &diff.writes {
        if previous.is_some_and(|p| p >= write.account) {
            return false;
        }
        previous = Some(write.account);
        let prior = accounts.get(&write.account).copied().unwrap_or_default();
        let version_delta = write.version.wrapping_sub(prior.version);
        if version_delta == 0
            || version_delta > diff.committed_tx_ids.len() as u64
            || write.version < prior.version
        {
            return false;
        }
        balance_delta += write.balance as i128 - prior.balance as i128;
    }
    balance_delta == 0
}

// ---------------------------------------------------------------------------
// Node runtime
// ---------------------------------------------------------------------------

/// Node construction parameters. Bind must be loopback; use port 0
/// for an ephemeral port and read it back from
/// [`NodeHandle::local_addr`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub node_id: NodeId,
    pub bind_addr: SocketAddr,
    pub genesis: Vec<(AccountId, u64)>,
    /// Bound on the inbound queue between reader threads and the
    /// runtime thread. Full = drop + close + count.
    pub inbound_queue_cap: usize,
    /// Per-frame payload cap, clamped to [`MAX_FRAME_BYTES`].
    pub max_frame_bytes: usize,
    /// Bound on out-of-order batches buffered behind a gap.
    pub max_buffered_batches: usize,
    /// Bound on simultaneous peer connections.
    pub max_connections: usize,
    /// Handshake deadline and socket write timeout.
    pub io_timeout: Duration,
    /// Close a connection with no complete frame for this long.
    pub idle_timeout: Duration,
    /// Hard gate: this runtime is simulation-only and
    /// unauthenticated; starting requires explicit acknowledgement.
    pub simulation_only_acknowledged: bool,
    /// Pinned peer allowlist; empty = any loopback peer (sim).
    pub allowed_peer_ids: Vec<NodeId>,
    /// Trusted diff producers. Empty = diff producer
    /// must equal the sending peer's claimed id (no relay).
    /// Non-empty = producer must be listed (relay allowed).
    /// Claimed ids are unauthenticated simulation identity.
    pub trusted_producer_ids: Vec<NodeId>,
    /// Flood gate: at most `max_accepts_per_window` new
    /// connections are accepted per `accept_window`; excess accepts
    /// are closed without a reply (no amplification, no reader
    /// thread spawned) and counted in `connections_rejected`.
    pub accept_window: Duration,
    pub max_accepts_per_window: usize,
    /// Flood gate: after this many malformed/oversized frames
    /// inside one window, new connections are refused for the rest
    /// of the window plus one window of cooldown. `0` disables the
    /// malformed cooldown (the accept cap still applies).
    pub max_malformed_per_window: usize,
}

impl NodeConfig {
    pub fn new(node_id: NodeId, genesis: Vec<(AccountId, u64)>) -> Self {
        Self {
            node_id,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            genesis,
            inbound_queue_cap: 256,
            max_frame_bytes: MAX_FRAME_BYTES,
            max_buffered_batches: DEFAULT_MAX_BUFFERED_BATCHES,
            max_connections: 64,
            io_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            simulation_only_acknowledged: true,
            allowed_peer_ids: Vec::new(),
            trusted_producer_ids: Vec::new(),
            accept_window: Duration::from_secs(1),
            max_accepts_per_window: 512,
            max_malformed_per_window: 128,
        }
    }

    fn validate(&self) -> Result<(), NetError> {
        if !self.bind_addr.ip().is_loopback() {
            return Err(NetError::NonLoopbackBind(self.bind_addr));
        }
        if self.inbound_queue_cap == 0 || self.inbound_queue_cap > MAX_INBOUND_QUEUE_CAP {
            return Err(NetError::InvalidConfig(
                "inbound_queue_cap outside 1..=MAX_INBOUND_QUEUE_CAP",
            ));
        }
        if self.max_frame_bytes < 64 {
            return Err(NetError::InvalidConfig("max_frame_bytes must be >= 64"));
        }
        if self.max_buffered_batches == 0 || self.max_buffered_batches > MAX_BUFFERED_BATCHES_CAP {
            return Err(NetError::InvalidConfig(
                "max_buffered_batches outside 1..=MAX_BUFFERED_BATCHES_CAP",
            ));
        }
        if self.max_connections == 0 || self.max_connections > MAX_NODE_CONNECTIONS {
            return Err(NetError::InvalidConfig(
                "max_connections outside 1..=MAX_NODE_CONNECTIONS",
            ));
        }
        if self.genesis.len() > MAX_GENESIS_ACCOUNTS {
            return Err(NetError::InvalidConfig(
                "genesis accounts exceed MAX_GENESIS_ACCOUNTS",
            ));
        }
        if self.allowed_peer_ids.contains(&self.node_id)
            || self.trusted_producer_ids.contains(&self.node_id)
        {
            return Err(NetError::InvalidConfig(
                "peer allowlist/trusted producers must not contain own node id",
            ));
        }
        if !self.simulation_only_acknowledged {
            return Err(NetError::InvalidConfig(
                "simulation_only_acknowledged must be true: unauthenticated simulation runtime",
            ));
        }
        if self.io_timeout.is_zero()
            || self.idle_timeout.is_zero()
            || self.io_timeout > MAX_NODE_TIMEOUT
            || self.idle_timeout > MAX_NODE_TIMEOUT
        {
            return Err(NetError::InvalidConfig(
                "timeouts outside (0, MAX_NODE_TIMEOUT]",
            ));
        }
        if self.accept_window < MIN_ACCEPT_WINDOW || self.accept_window > MAX_ACCEPT_WINDOW {
            return Err(NetError::InvalidConfig(
                "accept_window outside [MIN_ACCEPT_WINDOW, MAX_ACCEPT_WINDOW]",
            ));
        }
        if self.max_accepts_per_window == 0
            || self.max_accepts_per_window > MAX_ACCEPTS_PER_WINDOW_CAP
        {
            return Err(NetError::InvalidConfig(
                "max_accepts_per_window outside 1..=MAX_ACCEPTS_PER_WINDOW_CAP",
            ));
        }
        if self.max_malformed_per_window > MAX_MALFORMED_PER_WINDOW_CAP {
            return Err(NetError::InvalidConfig(
                "max_malformed_per_window above MAX_MALFORMED_PER_WINDOW_CAP",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct SharedStats {
    malformed_frames: AtomicU64,
    oversized_frames: AtomicU64,
    handshake_rejected: AtomicU64,
    queue_dropped: AtomicU64,
    connections_accepted: AtomicU64,
    connections_rejected: AtomicU64,
    idle_timeouts: AtomicU64,
    active_connections: AtomicUsize,
}

/// Counters owned by the runtime thread, published as a snapshot.
#[derive(Debug, Clone)]
struct RuntimeSnapshot {
    next_batch: u64,
    buffered_batches: usize,
    root: StateRoot,
    committed_txs: u64,
    failed_txs: u64,
    duplicate_txs: u64,
    duplicate_batches: u64,
    root_mismatches: u64,
    protocol_errors: u64,
    retained_diffs: usize,
}

enum Inbound {
    Message {
        msg: NetMessage,
        writer: Arc<Mutex<TcpStream>>,
        /// Handshake-claimed sender id (unauthenticated, sim).
        sender: NodeId,
    },
}

struct NodeCore {
    node_id: NodeId,
    state: LocalState,
    next_batch: u64,
    inbox: BTreeMap<u64, NetMessage>,
    retained_diffs: BTreeMap<u64, StateDiffMessage>,
    max_buffered_batches: usize,
    committed_txs: u64,
    failed_txs: u64,
    duplicate_txs: u64,
    duplicate_batches: u64,
    root_mismatches: u64,
    protocol_errors: u64,
    /// Buffered diff that failed root verification at its turn; not
    /// retried (or recounted) on every later delivery.
    stuck_batch: Option<u64>,
    trusted_producer_ids: Vec<NodeId>,
}

impl NodeCore {
    fn snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            next_batch: self.next_batch,
            buffered_batches: self.inbox.len(),
            root: self.state.root(),
            committed_txs: self.committed_txs,
            failed_txs: self.failed_txs,
            duplicate_txs: self.duplicate_txs,
            duplicate_batches: self.duplicate_batches,
            root_mismatches: self.root_mismatches,
            protocol_errors: self.protocol_errors,
            retained_diffs: self.retained_diffs.len(),
        }
    }

    fn retain_diff(&mut self, diff: StateDiffMessage) {
        self.retained_diffs.insert(diff.batch_id, diff);
        while self.retained_diffs.len() > MAX_RETAINED_DIFFS {
            if let Some(oldest) = self.retained_diffs.keys().next().copied() {
                self.retained_diffs.remove(&oldest);
            }
        }
    }

    fn record_outcome(&mut self, committed: usize, failed: usize, duplicates: usize) {
        self.committed_txs += committed as u64;
        self.failed_txs += failed as u64;
        self.duplicate_txs += duplicates as u64;
    }

    /// Applies the message for `next_batch`. Caller guarantees
    /// `batch_id == next_batch`. A diff is verified on a scratch
    /// copy first; on root mismatch nothing is committed.
    fn apply_next(&mut self, msg: NetMessage) -> AckOutcome {
        match msg {
            NetMessage::Batch(batch) => {
                let outcome = self.state.execute_batch(&batch.txs);
                self.record_outcome(
                    outcome.committed.len(),
                    outcome.failed.len(),
                    outcome.duplicates.len(),
                );
                let diff = StateDiffMessage {
                    batch_id: batch.batch_id,
                    producer: self.node_id,
                    tx_ids: batch.txs.iter().map(|tx| tx.id).collect(),
                    committed_tx_ids: outcome.committed,
                    failed_tx_ids: outcome.failed,
                    duplicate_tx_ids: outcome.duplicates,
                    writes: outcome.writes,
                    root_after: self.state.root(),
                };
                self.retain_diff(diff);
                self.next_batch += 1;
                AckOutcome::Applied
            }
            NetMessage::StateDiff(diff) => {
                if !diff_transition_valid(&self.state.accounts, &self.state.seen, &diff) {
                    self.protocol_errors += 1;
                    return AckOutcome::RejectedInvalid;
                }
                let mut scratch = self.state.clone();
                scratch.apply_diff(&diff);
                if scratch.root() != diff.root_after {
                    self.root_mismatches += 1;
                    return AckOutcome::RejectedRootMismatch;
                }
                self.state = scratch;
                self.record_outcome(
                    diff.committed_tx_ids.len(),
                    diff.failed_tx_ids.len(),
                    diff.duplicate_tx_ids.len(),
                );
                self.retain_diff(diff);
                self.next_batch += 1;
                AckOutcome::Applied
            }
            _ => unreachable!("apply_next only called for batch/diff"),
        }
    }

    fn drain_inbox(&mut self) {
        while self.stuck_batch != Some(self.next_batch) {
            let Some(msg) = self.inbox.remove(&self.next_batch) else {
                break;
            };
            let batch_id = self.next_batch;
            if matches!(
                self.apply_next(msg.clone()),
                AckOutcome::RejectedRootMismatch | AckOutcome::RejectedInvalid
            ) {
                // Keep it buffered and stuck; counted once in
                // apply_next. A corrected replacement cannot be
                // delivered (it would read as a duplicate), so this
                // needs operator intervention — see module docs.
                self.inbox.insert(batch_id, msg);
                self.stuck_batch = Some(batch_id);
                break;
            }
        }
    }

    fn deliver(&mut self, msg: NetMessage, sender: NodeId) -> Ack {
        let batch_id = match &msg {
            NetMessage::Batch(batch) => batch.batch_id,
            NetMessage::StateDiff(diff) => diff.batch_id,
            _ => unreachable!("deliver only called for batch/diff"),
        };
        // Producer binding to claimed sender / trust list.
        let producer_ok = match &msg {
            NetMessage::StateDiff(diff) => {
                if self.trusted_producer_ids.is_empty() {
                    diff.producer == sender
                } else {
                    self.trusted_producer_ids.contains(&diff.producer)
                }
            }
            _ => true,
        };
        let outcome = if !producer_ok {
            AckOutcome::RejectedInvalid
        } else if batch_id == self.next_batch && self.stuck_batch == Some(batch_id) {
            // Corrected replacement for stuck batch.
            let outcome = self.apply_next(msg);
            if outcome == AckOutcome::Applied {
                self.inbox.remove(&batch_id);
                self.stuck_batch = None;
                self.drain_inbox();
            }
            outcome
        } else if batch_id < self.next_batch {
            self.duplicate_batches += 1;
            AckOutcome::Duplicate
        } else if batch_id > self.next_batch && self.inbox.contains_key(&batch_id) {
            // Buffered entry replaceable (anti-squat recovery).
            self.inbox.insert(batch_id, msg);
            AckOutcome::Buffered
        } else if batch_id == self.next_batch {
            let outcome = self.apply_next(msg);
            if outcome == AckOutcome::Applied {
                self.drain_inbox();
            }
            outcome
        } else if batch_id - self.next_batch > self.max_buffered_batches as u64 {
            AckOutcome::RejectedGapTooLarge
        } else if self.inbox.len() >= self.max_buffered_batches {
            AckOutcome::RejectedBufferFull
        } else {
            self.inbox.insert(batch_id, msg);
            AckOutcome::Buffered
        };
        Ack {
            batch_id,
            outcome,
            next_batch: self.next_batch,
            root: self.state.root(),
        }
    }
}

fn status_from(
    node_id: NodeId,
    snapshot: &RuntimeSnapshot,
    stats: &SharedStats,
    connected_peers: usize,
) -> NodeStatus {
    NodeStatus {
        label: NET_SIMULATION_LABEL,
        node_id,
        next_batch: snapshot.next_batch,
        applied_batches: snapshot.next_batch,
        buffered_batches: snapshot.buffered_batches,
        missing_batch: (snapshot.buffered_batches > 0).then_some(snapshot.next_batch),
        root: snapshot.root,
        committed_txs: snapshot.committed_txs,
        failed_txs: snapshot.failed_txs,
        duplicate_txs: snapshot.duplicate_txs,
        duplicate_batches: snapshot.duplicate_batches,
        root_mismatches: snapshot.root_mismatches,
        protocol_errors: snapshot.protocol_errors,
        malformed_frames: stats.malformed_frames.load(Ordering::Relaxed),
        oversized_frames: stats.oversized_frames.load(Ordering::Relaxed),
        handshake_rejected: stats.handshake_rejected.load(Ordering::Relaxed),
        queue_dropped: stats.queue_dropped.load(Ordering::Relaxed),
        connections_accepted: stats.connections_accepted.load(Ordering::Relaxed),
        connections_rejected: stats.connections_rejected.load(Ordering::Relaxed),
        idle_timeouts: stats.idle_timeouts.load(Ordering::Relaxed),
        connected_peers,
        retained_diffs: snapshot.retained_diffs,
    }
}

/// Lock a runtime mutex, recovering from poisoning instead of
/// panicking. Every mutex in this module guards plain data (a
/// snapshot, a peer-id set, reader join handles, flood-gate
/// counters, one socket writer): a panic elsewhere while holding
/// one cannot corrupt it beyond a possibly partial counter/set
/// update, while `lock().unwrap()` would turn one thread's bug
/// into a cascade -- status, listener, readers and even
/// [`NodeHandle::shutdown`] all panicking, so threads could never
/// be joined. Same rationale as the halt-registry lock in
/// `shc-oracle`'s PQ auth and the root-cache lock in
/// `crate::state`. Recovery never widens admission: the flood
/// gate's counters and the separate `max_connections` cap still
/// bound accepts, and a recovered peer set can only lose or keep
/// an id, never invent trust (ids are unauthenticated simulation
/// identity here regardless).
fn lock_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Handle to a running node. Dropping it signals shutdown; call
/// [`NodeHandle::shutdown`] to also join every thread.
pub struct NodeHandle {
    node_id: NodeId,
    local_addr: SocketAddr,
    snapshot: Arc<Mutex<RuntimeSnapshot>>,
    stats: Arc<SharedStats>,
    peers: Arc<Mutex<HashSet<NodeId>>>,
    shutdown_flag: Arc<AtomicBool>,
    listener_thread: Option<JoinHandle<()>>,
    runtime_thread: Option<JoinHandle<()>>,
    reader_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl NodeHandle {
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Local status snapshot (no socket round trip). For the
    /// over-the-wire view use [`PeerConnection::query_root`].
    pub fn status(&self) -> NodeStatus {
        let snapshot = lock_recover(&self.snapshot).clone();
        let connected = lock_recover(&self.peers).len();
        status_from(self.node_id, &snapshot, &self.stats, connected)
    }

    /// Polls the local snapshot until `predicate` holds or the
    /// timeout expires; returns the last status either way. For
    /// asserting on asynchronously-counted events (e.g. an oversized
    /// frame rejected by a reader thread) without sleeping blindly.
    pub fn wait_until<F: Fn(&NodeStatus) -> bool>(
        &self,
        timeout: Duration,
        predicate: F,
    ) -> NodeStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status();
            if predicate(&status) || Instant::now() >= deadline {
                return status;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Signals shutdown and joins the listener, reader and runtime
    /// threads. Bounded by the reader poll interval, not by peer
    /// behaviour.
    pub fn shutdown(mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(thread) = self.listener_thread.take() {
            let _ = thread.join();
        }
        let readers: Vec<JoinHandle<()>> = std::mem::take(&mut *lock_recover(&self.reader_threads));
        for reader in readers {
            let _ = reader.join();
        }
        if let Some(thread) = self.runtime_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
    }
}

/// Entry point mirroring the module name.
pub struct NodeRuntime;

impl NodeRuntime {
    /// Starts one node: binds loopback, spawns runtime + listener
    /// threads, returns immediately with the bound address.
    pub fn start(config: NodeConfig) -> Result<NodeHandle, NetError> {
        config.validate()?;
        let mut genesis_map: BTreeMap<AccountId, u64> = BTreeMap::new();
        for (account, balance) in &config.genesis {
            if genesis_map.insert(*account, *balance).is_some() {
                return Err(NetError::DuplicateGenesisAccount(*account));
            }
        }
        let listener = TcpListener::bind(config.bind_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let mut state = LocalState::default();
        for (account, balance) in &genesis_map {
            state.accounts.insert(
                *account,
                AccountSim {
                    balance: *balance,
                    version: 0,
                },
            );
        }
        let core = NodeCore {
            node_id: config.node_id,
            state,
            next_batch: 0,
            inbox: BTreeMap::new(),
            retained_diffs: BTreeMap::new(),
            max_buffered_batches: config.max_buffered_batches,
            committed_txs: 0,
            failed_txs: 0,
            duplicate_txs: 0,
            duplicate_batches: 0,
            root_mismatches: 0,
            protocol_errors: 0,
            stuck_batch: None,
            trusted_producer_ids: config.trusted_producer_ids.clone(),
        };
        let snapshot = Arc::new(Mutex::new(core.snapshot()));
        let stats = Arc::new(SharedStats::default());
        let peers: Arc<Mutex<HashSet<NodeId>>> = Arc::new(Mutex::new(HashSet::new()));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let reader_threads: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let (inbound_tx, inbound_rx) = sync_channel::<Inbound>(config.inbound_queue_cap);

        // Builder spawn, not thread::spawn: an OS spawn failure
        // (thread/memory exhaustion) is a start error the caller
        // can report, not a panic. NetError::Io directly, since
        // the From impl maps WouldBlock to a timeout, which a
        // spawn EAGAIN is not.
        let runtime_thread = {
            let snapshot = Arc::clone(&snapshot);
            let stats = Arc::clone(&stats);
            let peers = Arc::clone(&peers);
            let max_frame = config.max_frame_bytes.min(MAX_FRAME_BYTES);
            std::thread::Builder::new()
                .name("hypercore-net-runtime".to_string())
                .spawn(move || runtime_loop(core, inbound_rx, snapshot, stats, peers, max_frame))
                .map_err(NetError::Io)?
        };

        let node_id = config.node_id;
        let flood_gate = Arc::new(Mutex::new(AcceptFloodGate::new(
            config.accept_window,
            config.max_accepts_per_window,
            config.max_malformed_per_window,
        )));
        let epoch = Instant::now();
        let listener_thread = {
            let stats = Arc::clone(&stats);
            let peers = Arc::clone(&peers);
            let snapshot = Arc::clone(&snapshot);
            let shutdown_flag = Arc::clone(&shutdown_flag);
            let reader_threads = Arc::clone(&reader_threads);
            match std::thread::Builder::new()
                .name("hypercore-net-listener".to_string())
                .spawn(move || {
                    listener_loop(
                        listener,
                        config,
                        inbound_tx,
                        stats,
                        peers,
                        snapshot,
                        shutdown_flag,
                        reader_threads,
                        flood_gate,
                        epoch,
                    )
                }) {
                Ok(thread) => thread,
                Err(err) => {
                    // The failed spawn dropped the closure and with
                    // it the only inbound sender, so the runtime
                    // loop exits on channel close; join it instead
                    // of leaking a thread past a failed start.
                    let _ = runtime_thread.join();
                    return Err(NetError::Io(err));
                }
            }
        };

        Ok(NodeHandle {
            node_id,
            local_addr,
            snapshot,
            stats,
            peers,
            shutdown_flag,
            listener_thread: Some(listener_thread),
            runtime_thread: Some(runtime_thread),
            reader_threads,
        })
    }
}

fn runtime_loop(
    mut core: NodeCore,
    inbound_rx: Receiver<Inbound>,
    snapshot: Arc<Mutex<RuntimeSnapshot>>,
    stats: Arc<SharedStats>,
    peers: Arc<Mutex<HashSet<NodeId>>>,
    max_frame: usize,
) {
    // Exits when every sender (listener + readers) is dropped.
    while let Ok(Inbound::Message {
        msg,
        writer,
        sender,
    }) = inbound_rx.recv()
    {
        let reply: Option<NetMessage> = match msg {
            NetMessage::Batch(_) | NetMessage::StateDiff(_) => {
                Some(NetMessage::Ack(core.deliver(msg, sender)))
            }
            NetMessage::RootQuery => {
                let connected = lock_recover(&peers).len();
                Some(NetMessage::RootReport(Box::new(status_from(
                    core.node_id,
                    &core.snapshot(),
                    &stats,
                    connected,
                ))))
            }
            NetMessage::DiffQuery { batch_id } => Some(NetMessage::DiffReport {
                batch_id,
                diff: core.retained_diffs.get(&batch_id).cloned(),
            }),
            NetMessage::Goodbye => None,
            // Hello/HelloAck/Ack/RootReport/DiffReport/Error from a
            // peer after handshake are protocol violations.
            other => {
                core.protocol_errors += 1;
                let _ = other;
                Some(NetMessage::Error {
                    code: error_code::PROTOCOL,
                    message: "unexpected message kind for a node".to_string(),
                })
            }
        };
        *lock_recover(&snapshot) = core.snapshot();
        if let Some(reply) = reply {
            let is_error = matches!(reply, NetMessage::Error { .. });
            {
                let mut stream = lock_recover(&writer);
                let _ = write_frame(&mut stream, &reply, max_frame);
                if is_error {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn listener_loop(
    listener: TcpListener,
    config: NodeConfig,
    inbound_tx: SyncSender<Inbound>,
    stats: Arc<SharedStats>,
    peers: Arc<Mutex<HashSet<NodeId>>>,
    snapshot: Arc<Mutex<RuntimeSnapshot>>,
    shutdown_flag: Arc<AtomicBool>,
    reader_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    flood_gate: Arc<Mutex<AcceptFloodGate>>,
    epoch: Instant,
) {
    while !shutdown_flag.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                // Defence in depth: the bind is already loopback,
                // but a non-loopback source is refused and counted
                // rather than trusted to be impossible.
                if !peer_addr.ip().is_loopback() {
                    stats.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                // Accept-rate + malformed-cooldown gate,
                // checked before spawning any reader thread. A
                // refused flood connection gets no reply (nothing
                // to amplify, nothing to block on).
                let now_ms = epoch.elapsed().as_millis() as u64;
                if !lock_recover(&flood_gate).try_accept(now_ms) {
                    stats.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                if stats.active_connections.load(Ordering::Relaxed) >= config.max_connections {
                    stats.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    // Bound the error write. An accepted
                    // socket has no write timeout by default, so a
                    // peer that never reads could otherwise pin
                    // this listener thread inside write_all.
                    let _ = stream.set_write_timeout(Some(config.io_timeout));
                    write_error_best_effort(
                        &stream,
                        error_code::TOO_MANY_CONNECTIONS,
                        "too many connections",
                    );
                    continue;
                }
                // active_connections is charged before the spawn
                // so a fast-finishing reader cannot decrement it
                // below the charge; connections_accepted is only
                // counted once a reader actually owns the socket,
                // keeping accepted+rejected = attempts.
                stats.active_connections.fetch_add(1, Ordering::Relaxed);
                let reader = {
                    let config = config.clone();
                    let inbound_tx = inbound_tx.clone();
                    let stats = Arc::clone(&stats);
                    let peers = Arc::clone(&peers);
                    let snapshot = Arc::clone(&snapshot);
                    let shutdown_flag = Arc::clone(&shutdown_flag);
                    let flood_gate = Arc::clone(&flood_gate);
                    std::thread::Builder::new()
                        .name("hypercore-net-reader".to_string())
                        .spawn(move || {
                            reader_loop(
                                stream,
                                config,
                                inbound_tx,
                                stats,
                                peers,
                                snapshot,
                                shutdown_flag,
                                flood_gate,
                                epoch,
                            )
                        })
                };
                match reader {
                    Ok(reader) => {
                        stats.connections_accepted.fetch_add(1, Ordering::Relaxed);
                        let mut handles = lock_recover(&reader_threads);
                        handles.retain(|h| !h.is_finished());
                        handles.push(reader);
                    }
                    Err(_) => {
                        // Spawn failure (thread/memory exhaustion):
                        // the dropped closure closed the socket.
                        // Refuse this connection and keep listening
                        // instead of panicking the listener thread
                        // and silently killing the node.
                        stats.active_connections.fetch_sub(1, Ordering::Relaxed);
                        stats.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Reads one complete frame, polling so shutdown/idle deadlines are
/// honoured and partial frames survive read timeouts.
/// `Ok(None)` = clean EOF, shutdown, or idle timeout (already
/// counted/reported by the caller via the returned flag).
enum FrameRead {
    Message(NetMessage),
    Closed,
    IdleTimeout,
}

fn read_frame_polling(
    stream: &mut TcpStream,
    decoder: &mut FrameDecoder,
    cap: usize,
    shutdown_flag: &AtomicBool,
    deadline: Instant,
) -> Result<FrameRead, NetError> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(msg) = decoder.try_next(cap)? {
            return Ok(FrameRead::Message(msg));
        }
        if shutdown_flag.load(Ordering::SeqCst) {
            return Ok(FrameRead::Closed);
        }
        if Instant::now() >= deadline {
            return Ok(FrameRead::IdleTimeout);
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(FrameRead::Closed),
            Ok(n) => decoder.push(&chunk[..n]),
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) => return Err(NetError::from(err)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reader_loop(
    mut stream: TcpStream,
    config: NodeConfig,
    inbound_tx: SyncSender<Inbound>,
    stats: Arc<SharedStats>,
    peers: Arc<Mutex<HashSet<NodeId>>>,
    snapshot: Arc<Mutex<RuntimeSnapshot>>,
    shutdown_flag: Arc<AtomicBool>,
    flood_gate: Arc<Mutex<AcceptFloodGate>>,
    epoch: Instant,
) {
    let cap = config.max_frame_bytes.min(MAX_FRAME_BYTES);
    let poll = Duration::from_millis(25);
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(poll));
    let _ = stream.set_write_timeout(Some(config.io_timeout));
    let _ = stream.set_nodelay(true);
    let writer = match stream.try_clone() {
        Ok(clone) => Arc::new(Mutex::new(clone)),
        Err(_) => {
            stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };
    let mut decoder = FrameDecoder::new();
    let mut claimed_id: Option<NodeId> = None;

    // Handshake: first frame must be Hello, within io_timeout.
    let handshake_deadline = Instant::now() + config.io_timeout;
    match read_frame_polling(
        &mut stream,
        &mut decoder,
        cap,
        &shutdown_flag,
        handshake_deadline,
    ) {
        Ok(FrameRead::Message(NetMessage::Hello { node_id })) => {
            let duplicate = {
                let mut peers = lock_recover(&peers);
                if node_id == config.node_id
                    || peers.contains(&node_id)
                    || (!config.allowed_peer_ids.is_empty()
                        && !config.allowed_peer_ids.contains(&node_id))
                {
                    true
                } else {
                    peers.insert(node_id);
                    false
                }
            };
            if duplicate {
                stats.handshake_rejected.fetch_add(1, Ordering::Relaxed);
                write_error_best_effort(
                    &stream,
                    error_code::DUPLICATE_PEER,
                    "node id already connected or is this node",
                );
            } else {
                claimed_id = Some(node_id);
                let snap = lock_recover(&snapshot).clone();
                let ack = NetMessage::HelloAck {
                    node_id: config.node_id,
                    next_batch: snap.next_batch,
                    root: snap.root,
                };
                if write_frame(&mut lock_recover(&writer), &ack, cap).is_err() {
                    claimed_id = None;
                    lock_recover(&peers).remove(&node_id);
                }
            }
        }
        Ok(FrameRead::Message(_)) => {
            stats.handshake_rejected.fetch_add(1, Ordering::Relaxed);
            write_error_best_effort(
                &stream,
                error_code::HANDSHAKE_REQUIRED,
                "first frame must be Hello",
            );
        }
        Ok(FrameRead::IdleTimeout) => {
            stats.handshake_rejected.fetch_add(1, Ordering::Relaxed);
            stats.idle_timeouts.fetch_add(1, Ordering::Relaxed);
        }
        Ok(FrameRead::Closed) => {}
        Err(err) => count_frame_error(&stats, &err, &stream, &flood_gate, epoch),
    }

    if claimed_id.is_some() {
        let mut last_frame_at = Instant::now();
        loop {
            let deadline = last_frame_at + config.idle_timeout;
            match read_frame_polling(&mut stream, &mut decoder, cap, &shutdown_flag, deadline) {
                Ok(FrameRead::Message(NetMessage::Goodbye)) => break,
                Ok(FrameRead::Message(msg)) => {
                    last_frame_at = Instant::now();
                    let inbound = Inbound::Message {
                        msg,
                        writer: Arc::clone(&writer),
                        sender: claimed_id.unwrap_or(u32::MAX),
                    };
                    match inbound_tx.try_send(inbound) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
                            write_error_best_effort(
                                &stream,
                                error_code::QUEUE_FULL,
                                "inbound queue full",
                            );
                            break;
                        }
                        Err(TrySendError::Disconnected(_)) => break,
                    }
                }
                Ok(FrameRead::IdleTimeout) => {
                    stats.idle_timeouts.fetch_add(1, Ordering::Relaxed);
                    write_error_best_effort(&stream, error_code::IDLE_TIMEOUT, "idle timeout");
                    break;
                }
                Ok(FrameRead::Closed) => break,
                Err(err) => {
                    count_frame_error(&stats, &err, &stream, &flood_gate, epoch);
                    break;
                }
            }
        }
    }

    if let Some(node_id) = claimed_id {
        lock_recover(&peers).remove(&node_id);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    stats.active_connections.fetch_sub(1, Ordering::Relaxed);
}

fn count_frame_error(
    stats: &SharedStats,
    err: &NetError,
    stream: &TcpStream,
    flood_gate: &Mutex<AcceptFloodGate>,
    epoch: Instant,
) {
    // Malformed/oversized frames feed the flood gate, so a
    // malformed-connection flood triggers the accept cooldown.
    if matches!(
        err,
        NetError::OversizedFrame { .. } | NetError::Malformed(_)
    ) {
        lock_recover(flood_gate).record_malformed(epoch.elapsed().as_millis() as u64);
    }
    match err {
        NetError::OversizedFrame { .. } => {
            stats.oversized_frames.fetch_add(1, Ordering::Relaxed);
            write_error_best_effort(stream, error_code::OVERSIZED, "frame exceeds cap");
        }
        NetError::Malformed(_) => {
            stats.malformed_frames.fetch_add(1, Ordering::Relaxed);
            write_error_best_effort(stream, error_code::MALFORMED, "malformed frame");
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Peer connection (client side)
// ---------------------------------------------------------------------------

/// One outbound connection to a node, after handshake. Requests are
/// synchronous request/reply with a configured timeout; any error
/// breaks the connection (framing state untrustworthy) and later
/// calls fail with [`NetError::BrokenConnection`].
pub struct PeerConnection {
    stream: TcpStream,
    decoder: FrameDecoder,
    my_node_id: NodeId,
    peer_node_id: NodeId,
    peer_next_batch_at_connect: u64,
    peer_root_at_connect: StateRoot,
    timeout: Duration,
    max_frame_bytes: usize,
    broken: bool,
}

impl PeerConnection {
    /// Connects and handshakes, claiming `my_node_id`
    /// (unauthenticated simulation identity). `timeout` bounds the
    /// connect, the handshake, and every later request/reply, and
    /// must lie in `(0, MAX_PEER_TIMEOUT]`. A `HelloAck` claiming
    /// `my_node_id` itself is refused: a peer echoing our own id
    /// is a self-connection or a spoof, never a distinct peer.
    pub fn connect(
        addr: impl ToSocketAddrs,
        my_node_id: NodeId,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        Self::connect_inner(addr, my_node_id, None, timeout)
    }

    /// [`PeerConnection::connect`] additionally pinned to one
    /// expected peer id: a `HelloAck` claiming any other id is
    /// refused and the connection dropped. The claim is still
    /// unauthenticated simulation identity; pinning proves the
    /// endpoint at least claims to be the node the caller meant
    /// to reach, which is the strongest statement this protocol
    /// can make.
    pub fn connect_expected(
        addr: impl ToSocketAddrs,
        my_node_id: NodeId,
        expected_peer_id: NodeId,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        if expected_peer_id == my_node_id {
            return Err(NetError::InvalidConfig(
                "expected peer id must differ from own node id",
            ));
        }
        Self::connect_inner(addr, my_node_id, Some(expected_peer_id), timeout)
    }

    fn connect_inner(
        addr: impl ToSocketAddrs,
        my_node_id: NodeId,
        expected_peer_id: Option<NodeId>,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        if timeout.is_zero() || timeout > MAX_PEER_TIMEOUT {
            return Err(NetError::InvalidConfig(
                "peer timeout outside (0, MAX_PEER_TIMEOUT]",
            ));
        }
        let socket_addr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| NetError::Protocol("address resolved to nothing".to_string()))?;
        if !socket_addr.ip().is_loopback() {
            return Err(NetError::NonLoopbackBind(socket_addr));
        }
        let stream = TcpStream::connect_timeout(&socket_addr, timeout).map_err(|err| {
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut {
                NetError::Timeout {
                    operation: "connect",
                }
            } else {
                NetError::Io(err)
            }
        })?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let _ = stream.set_nodelay(true);
        let mut conn = Self {
            stream,
            decoder: FrameDecoder::new(),
            my_node_id,
            peer_node_id: 0,
            peer_next_batch_at_connect: 0,
            peer_root_at_connect: [0u8; 32],
            timeout,
            max_frame_bytes: MAX_FRAME_BYTES,
            broken: false,
        };
        conn.send(&NetMessage::Hello {
            node_id: my_node_id,
        })?;
        match conn.recv("handshake")? {
            NetMessage::HelloAck {
                node_id,
                next_batch,
                root,
            } => {
                if node_id == my_node_id {
                    let _ = conn.stream.shutdown(std::net::Shutdown::Both);
                    return Err(NetError::Protocol(
                        "HelloAck claims own node id (self-connection or spoof)".to_string(),
                    ));
                }
                if let Some(expected) = expected_peer_id
                    && node_id != expected
                {
                    let _ = conn.stream.shutdown(std::net::Shutdown::Both);
                    return Err(NetError::Protocol(format!(
                        "HelloAck claims node {node_id}, expected {expected}"
                    )));
                }
                conn.peer_node_id = node_id;
                conn.peer_next_batch_at_connect = next_batch;
                conn.peer_root_at_connect = root;
                Ok(conn)
            }
            NetMessage::Error { code, message } => Err(NetError::PeerError { code, message }),
            other => Err(NetError::Protocol(format!(
                "expected HelloAck, got {other:?}"
            ))),
        }
    }

    pub fn my_node_id(&self) -> NodeId {
        self.my_node_id
    }

    pub fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    /// Peer's height/root as reported in the handshake (a snapshot;
    /// use [`PeerConnection::query_root`] for current values).
    pub fn peer_snapshot_at_connect(&self) -> (u64, StateRoot) {
        (self.peer_next_batch_at_connect, self.peer_root_at_connect)
    }

    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), NetError> {
        if timeout.is_zero() || timeout > MAX_PEER_TIMEOUT {
            return Err(NetError::InvalidConfig(
                "peer timeout outside (0, MAX_PEER_TIMEOUT]",
            ));
        }
        self.timeout = timeout;
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        Ok(())
    }

    fn send(&mut self, msg: &NetMessage) -> Result<(), NetError> {
        if self.broken {
            return Err(NetError::BrokenConnection);
        }
        match write_frame(&mut self.stream, msg, self.max_frame_bytes) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.broken = true;
                Err(match err {
                    NetError::Timeout { .. } => NetError::Timeout { operation: "write" },
                    other => other,
                })
            }
        }
    }

    fn recv(&mut self, operation: &'static str) -> Result<NetMessage, NetError> {
        if self.broken {
            return Err(NetError::BrokenConnection);
        }
        let deadline = Instant::now() + self.timeout;
        let mut chunk = [0u8; 8192];
        loop {
            match self.decoder.try_next(self.max_frame_bytes) {
                Ok(Some(msg)) => return Ok(msg),
                Ok(None) => {}
                Err(err) => {
                    self.broken = true;
                    return Err(err);
                }
            }
            if Instant::now() >= deadline {
                self.broken = true;
                return Err(NetError::Timeout { operation });
            }
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    self.broken = true;
                    return Err(NetError::UnexpectedEof);
                }
                Ok(n) => self.decoder.push(&chunk[..n]),
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    self.broken = true;
                    return Err(NetError::Timeout { operation });
                }
                Err(err) => {
                    self.broken = true;
                    return Err(NetError::from(err));
                }
            }
        }
    }

    fn expect_ack(&mut self, batch_id: u64) -> Result<Ack, NetError> {
        match self.recv("ack")? {
            NetMessage::Ack(ack) if ack.batch_id == batch_id => Ok(ack),
            NetMessage::Ack(ack) => {
                self.broken = true;
                Err(NetError::Protocol(format!(
                    "ack for batch {} while waiting for {batch_id}",
                    ack.batch_id
                )))
            }
            NetMessage::Error { code, message } => {
                self.broken = true;
                Err(NetError::PeerError { code, message })
            }
            other => {
                self.broken = true;
                Err(NetError::Protocol(format!("expected Ack, got {other:?}")))
            }
        }
    }

    /// Delivers a batch for local execution; waits for its ack.
    pub fn send_batch(&mut self, batch: &BatchMessage) -> Result<Ack, NetError> {
        self.send(&NetMessage::Batch(batch.clone()))?;
        self.expect_ack(batch.batch_id)
    }

    /// Delivers a state diff for application without re-execution.
    pub fn send_diff(&mut self, diff: &StateDiffMessage) -> Result<Ack, NetError> {
        self.send(&NetMessage::StateDiff(diff.clone()))?;
        self.expect_ack(diff.batch_id)
    }

    /// Current status/root of the peer, over the wire. The
    /// report must claim the same node id the handshake pinned;
    /// a report for any other id breaks the connection instead
    /// of being returned as this peer's status.
    pub fn query_root(&mut self) -> Result<NodeStatus, NetError> {
        self.send(&NetMessage::RootQuery)?;
        match self.recv("root query")? {
            NetMessage::RootReport(status) if status.node_id == self.peer_node_id => Ok(*status),
            NetMessage::RootReport(status) => {
                self.broken = true;
                Err(NetError::Protocol(format!(
                    "RootReport for node {} while connected to {}",
                    status.node_id, self.peer_node_id
                )))
            }
            NetMessage::Error { code, message } => {
                self.broken = true;
                Err(NetError::PeerError { code, message })
            }
            other => {
                self.broken = true;
                Err(NetError::Protocol(format!(
                    "expected RootReport, got {other:?}"
                )))
            }
        }
    }

    /// Fetches a retained state diff, for resyncing another peer.
    pub fn query_diff(&mut self, batch_id: u64) -> Result<StateDiffMessage, NetError> {
        self.send(&NetMessage::DiffQuery { batch_id })?;
        match self.recv("diff query")? {
            NetMessage::DiffReport {
                batch_id: reported,
                diff: Some(diff),
            } if reported == batch_id => Ok(diff),
            NetMessage::DiffReport {
                batch_id: reported,
                diff: None,
            } if reported == batch_id => Err(NetError::DiffNotRetained(batch_id)),
            NetMessage::DiffReport {
                batch_id: reported, ..
            } => {
                self.broken = true;
                Err(NetError::Protocol(format!(
                    "DiffReport for batch {reported} while waiting for {batch_id}"
                )))
            }
            NetMessage::Error { code, message } => {
                self.broken = true;
                Err(NetError::PeerError { code, message })
            }
            other => {
                self.broken = true;
                Err(NetError::Protocol(format!(
                    "expected DiffReport, got {other:?}"
                )))
            }
        }
    }

    /// Best-effort polite close.
    pub fn close(mut self) {
        let _ = self.send(&NetMessage::Goodbye);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

// ---------------------------------------------------------------------------
// Distribution / sync / verification helpers
// ---------------------------------------------------------------------------

/// Outcome of fanning one batch/diff out to several peers. A
/// timeout is counted separately: the delivery is a suspected drop
/// (the peer may or may not have applied it; re-delivery is safe
/// because duplicates are detected and not re-applied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionReport {
    pub label: &'static str,
    pub batch_id: u64,
    pub attempted: usize,
    pub applied: usize,
    pub buffered: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub timeouts: usize,
    pub errors: Vec<String>,
    pub acks: Vec<(NodeId, Ack)>,
}

fn distribute<F>(peers: &mut [PeerConnection], batch_id: u64, mut deliver: F) -> DistributionReport
where
    F: FnMut(&mut PeerConnection) -> Result<Ack, NetError>,
{
    let mut report = DistributionReport {
        label: NET_SIMULATION_LABEL,
        batch_id,
        attempted: peers.len(),
        applied: 0,
        buffered: 0,
        duplicates: 0,
        rejected: 0,
        timeouts: 0,
        errors: Vec::new(),
        acks: Vec::new(),
    };
    for peer in peers.iter_mut() {
        match deliver(peer) {
            Ok(ack) => {
                match ack.outcome {
                    AckOutcome::Applied => report.applied += 1,
                    AckOutcome::Buffered => report.buffered += 1,
                    AckOutcome::Duplicate => report.duplicates += 1,
                    AckOutcome::RejectedRootMismatch
                    | AckOutcome::RejectedBufferFull
                    | AckOutcome::RejectedGapTooLarge
                    | AckOutcome::RejectedInvalid => report.rejected += 1,
                }
                report.acks.push((peer.peer_node_id(), ack));
            }
            Err(err) if err.is_timeout() => {
                report.timeouts += 1;
                report
                    .errors
                    .push(format!("peer {}: {err}", peer.peer_node_id()));
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("peer {}: {err}", peer.peer_node_id()));
            }
        }
    }
    report
}

/// Sends the same batch to every peer (replicated execution).
pub fn distribute_batch(peers: &mut [PeerConnection], batch: &BatchMessage) -> DistributionReport {
    distribute(peers, batch.batch_id, |peer| peer.send_batch(batch))
}

/// Sends the same state diff to every peer (diff sync).
pub fn distribute_diff(
    peers: &mut [PeerConnection],
    diff: &StateDiffMessage,
) -> DistributionReport {
    distribute(peers, diff.batch_id, |peer| peer.send_diff(diff))
}

/// Result of healing one lagging peer from a source peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub label: &'static str,
    pub target_node: NodeId,
    pub tip_next_batch: u64,
    pub diffs_sent: usize,
    pub final_next_batch: u64,
    pub final_root: StateRoot,
    /// True iff the target reached `tip_next_batch`.
    pub complete: bool,
    /// Why sync stopped short, when it did.
    pub stopped_reason: Option<String>,
}

/// Heals `target` up to `tip_next_batch` using diffs fetched from
/// `source`. The target's gap is read over the wire each round, so
/// buffered successors draining on their own are not re-sent.
pub fn sync_missing_diffs(
    source: &mut PeerConnection,
    target: &mut PeerConnection,
    tip_next_batch: u64,
) -> Result<SyncReport, NetError> {
    let mut diffs_sent = 0usize;
    loop {
        let status = target.query_root()?;
        if status.next_batch >= tip_next_batch {
            return Ok(SyncReport {
                label: NET_SIMULATION_LABEL,
                target_node: target.peer_node_id(),
                tip_next_batch,
                diffs_sent,
                final_next_batch: status.next_batch,
                final_root: status.root,
                complete: true,
                stopped_reason: None,
            });
        }
        if diffs_sent > (tip_next_batch as usize).saturating_add(1) {
            return Ok(SyncReport {
                label: NET_SIMULATION_LABEL,
                target_node: target.peer_node_id(),
                tip_next_batch,
                diffs_sent,
                final_next_batch: status.next_batch,
                final_root: status.root,
                complete: false,
                stopped_reason: Some("sync made no progress".to_string()),
            });
        }
        let diff = match source.query_diff(status.next_batch) {
            Ok(diff) => diff,
            Err(err) => {
                return Ok(SyncReport {
                    label: NET_SIMULATION_LABEL,
                    target_node: target.peer_node_id(),
                    tip_next_batch,
                    diffs_sent,
                    final_next_batch: status.next_batch,
                    final_root: status.root,
                    complete: false,
                    stopped_reason: Some(err.to_string()),
                });
            }
        };
        let ack = target.send_diff(&diff)?;
        diffs_sent += 1;
        if ack.outcome != AckOutcome::Applied && ack.outcome != AckOutcome::Duplicate {
            let after = target.query_root()?;
            return Ok(SyncReport {
                label: NET_SIMULATION_LABEL,
                target_node: target.peer_node_id(),
                tip_next_batch,
                diffs_sent,
                final_next_batch: after.next_batch,
                final_root: after.root,
                complete: after.next_batch >= tip_next_batch,
                stopped_reason: Some(format!(
                    "diff for batch {} acked {:?}",
                    ack.batch_id, ack.outcome
                )),
            });
        }
    }
}

/// Over-the-wire identical-root check across peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootVerification {
    pub label: &'static str,
    /// True iff every peer reports the same height and root.
    /// Simulation consistency only — not finality, not consensus.
    pub all_identical: bool,
    pub reports: Vec<NodeStatus>,
}

pub fn verify_identical_roots(
    peers: &mut [&mut PeerConnection],
) -> Result<RootVerification, NetError> {
    let mut reports = Vec::with_capacity(peers.len());
    for peer in peers.iter_mut() {
        reports.push(peer.query_root()?);
    }
    let all_identical = !reports.is_empty()
        && reports
            .iter()
            .all(|r| r.next_batch == reports[0].next_batch && r.root == reports[0].root);
    Ok(RootVerification {
        label: NET_SIMULATION_LABEL,
        all_identical,
        reports,
    })
}

// ---------------------------------------------------------------------------
// Shred-like packet fragmentation / reassembly / repair (model only)
// ---------------------------------------------------------------------------
//
// Compatibility target, not compatibility: canonical Solana block data
// travels as MTU-sized data shreds plus Reed-Solomon coding shreds in
// FEC sets, propagated through Turbine's stake-weighted tree and
// recovered by FEC or repair (see `docs/ARCHITECTURE.md` for
// sources and for what is verified vs unverified). This section models
// the *shape* of that data plane locally — fragment a message into
// bounded packets, deduplicate, reassemble out of order, name the
// missing indices in a repair request, serve repair from a bounded
// archive — with three explicit non-claims:
//
// * Parity is a **single XOR parity fragment** (recover exactly one
//   missing data fragment). It is not Reed-Solomon, not a 32:32 FEC
//   set, and requesting more than one parity fragment is rejected
//   rather than approximated. General FEC is must-prove work; the
//   scoped XOR/EVENODD code in `crate::erasure` is a separate module
//   and is not wired in here.
// * Fragments are **unauthenticated**: the SHA-256 digest binds header
//   and payload against accidental corruption and against a forger who
//   does not recompute it, but anyone can recompute it. There is no
//   leader signature and no Merkle proof, so a forged fragment can
//   occupy an index (first-wins) and force a digest failure at
//   completion; the assembly is then dropped so honest fragments can
//   restart it. Authentication is must-prove before any real peer
//   could be exposed to this.
// * Nothing here sends packets: no UDP, no Turbine tree, no gossip,
//   no QUIC. The packet codec is a strict local encoding so malformed
//   input handling can be tested before a transport exists.

/// Hard cap on one fragment's payload. Model value chosen under a
/// typical MTU; it is **not** a canonical shred size (canonical sizes
/// were not verified from a primary source for this module).
pub const MAX_SHRED_PAYLOAD_BYTES: usize = 1_024;
/// Hard cap on data fragments in one fragmented message.
pub const MAX_FRAGMENTS_PER_MESSAGE: u32 = 1_024;
/// Hard cap on a fragmented message, matching [`MAX_FRAME_BYTES`].
pub const MAX_FRAGMENTED_MESSAGE_BYTES: usize = MAX_FRAME_BYTES;
/// Parity fragments implemented: at most one XOR parity fragment.
/// More is rejected, never approximated as Reed-Solomon.
pub const MAX_PARITY_FRAGMENTS: u32 = 1;
/// Default bound on incomplete assemblies held at once.
pub const DEFAULT_MAX_REASSEMBLY_MESSAGES: usize = 256;
/// Hard cap on indices named in one repair request.
pub const MAX_REPAIR_INDICES: usize = 1_024;
/// Version byte of the local fragment packet encoding.
pub const FRAGMENT_PACKET_VERSION: u8 = 1;
/// Fixed header size of [`encode_fragment_packet`] output.
pub const FRAGMENT_PACKET_HEADER_BYTES: usize = 98;

const FRAGMENT_DIGEST_DOMAIN: &[u8] = b"shc-net-fragment-v1";
const FRAGMENT_MESSAGE_DOMAIN: &[u8] = b"shc-net-fragment-message-v1";

/// Whether a fragment carries message bytes or the XOR parity of all
/// data fragments (zero-padded to `chunk_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FragmentKind {
    Data,
    Parity,
}

impl FragmentKind {
    fn code(self) -> u8 {
        match self {
            FragmentKind::Data => 0,
            FragmentKind::Parity => 1,
        }
    }
    fn from_code(code: u8) -> Result<Self, FragmentError> {
        match code {
            0 => Ok(FragmentKind::Data),
            1 => Ok(FragmentKind::Parity),
            other => Err(FragmentError::Malformed(format!(
                "unknown fragment kind {other}"
            ))),
        }
    }
}

/// Errors from fragmentation, reassembly, dedup and repair. Every
/// rejection is explicit; nothing is silently truncated or repaired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FragmentError {
    EmptyMessage,
    MessageTooLarge {
        len: usize,
        cap: usize,
    },
    InvalidChunkLen(usize),
    TooManyFragments {
        count: u32,
        cap: u32,
    },
    /// More parity than the single XOR fragment implemented here.
    UnsupportedParityCount(u32),
    Malformed(String),
    DigestMismatch,
    MessageDigestMismatch,
    /// Same (slot, fec_set, index) or same assembly with different
    /// bytes/header. First copy wins; the conflict is counted.
    Conflict(String),
    /// A configured bound (assemblies, buffered bytes, archive,
    /// dedup set) would be exceeded. Nothing was stored.
    Capacity(&'static str),
    InvalidRepairRequest(String),
}

impl fmt::Display for FragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FragmentError::EmptyMessage => write!(f, "cannot fragment an empty message"),
            FragmentError::MessageTooLarge { len, cap } => {
                write!(f, "message {len} bytes exceeds cap {cap}")
            }
            FragmentError::InvalidChunkLen(len) => {
                write!(f, "chunk_len {len} outside 1..={MAX_SHRED_PAYLOAD_BYTES}")
            }
            FragmentError::TooManyFragments { count, cap } => {
                write!(f, "fragment count {count} exceeds cap {cap}")
            }
            FragmentError::UnsupportedParityCount(count) => write!(
                f,
                "parity count {count} unsupported: only 0 or 1 XOR parity fragment is implemented, Reed-Solomon FEC is not"
            ),
            FragmentError::Malformed(why) => write!(f, "malformed fragment: {why}"),
            FragmentError::DigestMismatch => write!(f, "fragment digest mismatch"),
            FragmentError::MessageDigestMismatch => {
                write!(f, "reassembled message digest mismatch; assembly dropped")
            }
            FragmentError::Conflict(why) => write!(f, "fragment conflict: {why}"),
            FragmentError::Capacity(what) => write!(f, "capacity exceeded: {what}"),
            FragmentError::InvalidRepairRequest(why) => {
                write!(f, "invalid repair request: {why}")
            }
        }
    }
}

impl std::error::Error for FragmentError {}

/// One shred-like packet fragment. `index` is the data index for
/// [`FragmentKind::Data`] (`0..data_count`) and `data_count` for the
/// single [`FragmentKind::Parity`] fragment, mirroring the canonical
/// idea that coding shreds are indexed after data shreds in an FEC
/// set (exact canonical indexing is unverified; see the doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFragment {
    pub slot: u64,
    pub fec_set_index: u32,
    pub index: u32,
    pub kind: FragmentKind,
    pub data_count: u32,
    pub chunk_len: u32,
    pub message_len: u32,
    /// Digest of the whole original message; checked at completion.
    pub message_digest: [u8; 32],
    /// Digest binding every header field and the payload. Integrity
    /// only — unauthenticated, anyone can recompute it.
    pub digest: [u8; 32],
    pub payload: Vec<u8>,
}

impl PacketFragment {
    /// Assembly identity: all fragments of one message share it.
    pub fn assembly_key(&self) -> (u64, u32) {
        (self.slot, self.fec_set_index)
    }

    /// Dedup identity: one slot in one FEC set.
    pub fn dedup_key(&self) -> (u64, u32, u32, FragmentKind) {
        (self.slot, self.fec_set_index, self.index, self.kind)
    }

    fn expected_payload_len(&self) -> usize {
        match self.kind {
            FragmentKind::Parity => self.chunk_len as usize,
            FragmentKind::Data => {
                if self.index + 1 < self.data_count {
                    self.chunk_len as usize
                } else {
                    // Last data fragment carries the remainder.
                    (self.message_len - self.index * self.chunk_len) as usize
                }
            }
        }
    }

    fn compute_digest(&self) -> [u8; 32] {
        crate::hash::hash_domain(
            FRAGMENT_DIGEST_DOMAIN,
            &[
                &self.slot.to_be_bytes(),
                &self.fec_set_index.to_be_bytes(),
                &self.index.to_be_bytes(),
                &[self.kind.code()],
                &self.data_count.to_be_bytes(),
                &self.chunk_len.to_be_bytes(),
                &self.message_len.to_be_bytes(),
                &self.message_digest,
                &self.payload,
            ],
        )
    }

    /// Structural + digest validation, run before any storage.
    /// Header consistency (`message_len` vs `data_count`/`chunk_len`,
    /// exact payload length per index) is checked so a fragment
    /// cannot claim a shape its payload does not have.
    pub fn validate(&self) -> Result<(), FragmentError> {
        if self.data_count == 0 || self.data_count > MAX_FRAGMENTS_PER_MESSAGE {
            return Err(FragmentError::Malformed(format!(
                "data_count {} outside 1..={MAX_FRAGMENTS_PER_MESSAGE}",
                self.data_count
            )));
        }
        if self.chunk_len == 0 || self.chunk_len as usize > MAX_SHRED_PAYLOAD_BYTES {
            return Err(FragmentError::InvalidChunkLen(self.chunk_len as usize));
        }
        if self.message_len == 0 || self.message_len as usize > MAX_FRAGMENTED_MESSAGE_BYTES {
            return Err(FragmentError::Malformed(format!(
                "message_len {} outside 1..={MAX_FRAGMENTED_MESSAGE_BYTES}",
                self.message_len
            )));
        }
        // (data_count-1)*chunk < message_len <= data_count*chunk
        let covered = u64::from(self.data_count) * u64::from(self.chunk_len);
        let before_last = covered - u64::from(self.chunk_len);
        if u64::from(self.message_len) <= before_last || u64::from(self.message_len) > covered {
            return Err(FragmentError::Malformed(format!(
                "message_len {} inconsistent with data_count {} chunk_len {}",
                self.message_len, self.data_count, self.chunk_len
            )));
        }
        match self.kind {
            FragmentKind::Data if self.index >= self.data_count => {
                return Err(FragmentError::Malformed(format!(
                    "data index {} >= data_count {}",
                    self.index, self.data_count
                )));
            }
            FragmentKind::Parity if self.index != self.data_count => {
                return Err(FragmentError::Malformed(format!(
                    "parity index {} != data_count {}",
                    self.index, self.data_count
                )));
            }
            _ => {}
        }
        if self.payload.len() != self.expected_payload_len() {
            return Err(FragmentError::Malformed(format!(
                "payload {} bytes, expected {} for index {}",
                self.payload.len(),
                self.expected_payload_len(),
                self.index
            )));
        }
        if self.compute_digest() != self.digest {
            return Err(FragmentError::DigestMismatch);
        }
        Ok(())
    }
}

/// Fragments `message` into data fragments of `chunk_len` payload
/// bytes, plus `parity_count` (0 or 1) XOR parity fragment. The
/// parity fragment recovers exactly one missing data fragment; with
/// `data_count == 1` it degenerates to a copy. This is a placeholder
/// for canonical Reed-Solomon FEC, labelled as such everywhere.
pub fn fragment_message(
    slot: u64,
    fec_set_index: u32,
    message: &[u8],
    chunk_len: usize,
    parity_count: u32,
) -> Result<Vec<PacketFragment>, FragmentError> {
    if message.is_empty() {
        return Err(FragmentError::EmptyMessage);
    }
    if message.len() > MAX_FRAGMENTED_MESSAGE_BYTES {
        return Err(FragmentError::MessageTooLarge {
            len: message.len(),
            cap: MAX_FRAGMENTED_MESSAGE_BYTES,
        });
    }
    if chunk_len == 0 || chunk_len > MAX_SHRED_PAYLOAD_BYTES {
        return Err(FragmentError::InvalidChunkLen(chunk_len));
    }
    if parity_count > MAX_PARITY_FRAGMENTS {
        return Err(FragmentError::UnsupportedParityCount(parity_count));
    }
    let data_count = message.len().div_ceil(chunk_len);
    if data_count > MAX_FRAGMENTS_PER_MESSAGE as usize {
        return Err(FragmentError::TooManyFragments {
            count: data_count as u32,
            cap: MAX_FRAGMENTS_PER_MESSAGE,
        });
    }
    let message_digest = crate::hash::hash_domain(FRAGMENT_MESSAGE_DOMAIN, &[message]);
    let mut fragments = Vec::with_capacity(data_count + parity_count as usize);
    let mut parity = vec![0u8; chunk_len];
    for (i, chunk) in message.chunks(chunk_len).enumerate() {
        for (p, b) in parity.iter_mut().zip(chunk.iter()) {
            *p ^= b;
        }
        let mut fragment = PacketFragment {
            slot,
            fec_set_index,
            index: i as u32,
            kind: FragmentKind::Data,
            data_count: data_count as u32,
            chunk_len: chunk_len as u32,
            message_len: message.len() as u32,
            message_digest,
            digest: [0u8; 32],
            payload: chunk.to_vec(),
        };
        fragment.digest = fragment.compute_digest();
        fragments.push(fragment);
    }
    if parity_count == 1 {
        let mut fragment = PacketFragment {
            slot,
            fec_set_index,
            index: data_count as u32,
            kind: FragmentKind::Parity,
            data_count: data_count as u32,
            chunk_len: chunk_len as u32,
            message_len: message.len() as u32,
            message_digest,
            digest: [0u8; 32],
            payload: parity,
        };
        fragment.digest = fragment.compute_digest();
        fragments.push(fragment);
    }
    Ok(fragments)
}

/// Strict local packet encoding of one fragment:
/// `[version][kind][slot u64][fec u32][index u32][data_count u32]
/// [chunk_len u32][message_len u32][message_digest 32][digest 32]
/// [payload_len u32][payload]`, big-endian, exact consumption.
/// This is a Hypercore model encoding, not a canonical shred layout.
pub fn encode_fragment_packet(fragment: &PacketFragment) -> Result<Vec<u8>, FragmentError> {
    fragment.validate()?;
    let mut out = Vec::with_capacity(FRAGMENT_PACKET_HEADER_BYTES + fragment.payload.len());
    out.push(FRAGMENT_PACKET_VERSION);
    out.push(fragment.kind.code());
    out.extend_from_slice(&fragment.slot.to_be_bytes());
    out.extend_from_slice(&fragment.fec_set_index.to_be_bytes());
    out.extend_from_slice(&fragment.index.to_be_bytes());
    out.extend_from_slice(&fragment.data_count.to_be_bytes());
    out.extend_from_slice(&fragment.chunk_len.to_be_bytes());
    out.extend_from_slice(&fragment.message_len.to_be_bytes());
    out.extend_from_slice(&fragment.message_digest);
    out.extend_from_slice(&fragment.digest);
    out.extend_from_slice(&(fragment.payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&fragment.payload);
    Ok(out)
}

/// Decodes one fragment packet. Declared payload length is checked
/// against the cap and the actual remaining bytes before copying;
/// trailing bytes, truncation, bad version/kind and digest mismatch
/// are all rejected.
pub fn decode_fragment_packet(packet: &[u8]) -> Result<PacketFragment, FragmentError> {
    if packet.len() < FRAGMENT_PACKET_HEADER_BYTES {
        return Err(FragmentError::Malformed(format!(
            "packet {} bytes shorter than {FRAGMENT_PACKET_HEADER_BYTES}-byte header",
            packet.len()
        )));
    }
    if packet.len() > FRAGMENT_PACKET_HEADER_BYTES + MAX_SHRED_PAYLOAD_BYTES {
        return Err(FragmentError::Malformed(format!(
            "packet {} bytes exceeds header + payload cap",
            packet.len()
        )));
    }
    let mut d = Decoder::new(packet);
    let version = d
        .u8()
        .map_err(|e| FragmentError::Malformed(e.to_string()))?;
    if version != FRAGMENT_PACKET_VERSION {
        return Err(FragmentError::Malformed(format!(
            "unknown fragment packet version {version}"
        )));
    }
    let kind = FragmentKind::from_code(
        d.u8()
            .map_err(|e| FragmentError::Malformed(e.to_string()))?,
    )?;
    let rd = |d: &mut Decoder<'_>| d.u32().map_err(|e| FragmentError::Malformed(e.to_string()));
    let slot = d
        .u64()
        .map_err(|e| FragmentError::Malformed(e.to_string()))?;
    let fec_set_index = rd(&mut d)?;
    let index = rd(&mut d)?;
    let data_count = rd(&mut d)?;
    let chunk_len = rd(&mut d)?;
    let message_len = rd(&mut d)?;
    let message_digest = d
        .bytes32()
        .map_err(|e| FragmentError::Malformed(e.to_string()))?;
    let digest = d
        .bytes32()
        .map_err(|e| FragmentError::Malformed(e.to_string()))?;
    let payload_len = rd(&mut d)? as usize;
    if payload_len > MAX_SHRED_PAYLOAD_BYTES {
        return Err(FragmentError::Malformed(format!(
            "declared payload {payload_len} exceeds cap {MAX_SHRED_PAYLOAD_BYTES}"
        )));
    }
    if payload_len != d.remaining() {
        return Err(FragmentError::Malformed(format!(
            "declared payload {payload_len} != remaining {} bytes (truncated or trailing)",
            d.remaining()
        )));
    }
    let payload = d
        .take(payload_len)
        .map_err(|e| FragmentError::Malformed(e.to_string()))?
        .to_vec();
    let fragment = PacketFragment {
        slot,
        fec_set_index,
        index,
        kind,
        data_count,
        chunk_len,
        message_len,
        message_digest,
        digest,
        payload,
    };
    fragment.validate()?;
    Ok(fragment)
}

/// Counters for reassembly, dedup and repair. Counted, never hidden:
/// duplicates, conflicts and capacity rejections are all visible.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FragmentStats {
    pub accepted: u64,
    pub duplicates: u64,
    pub duplicate_completed: u64,
    pub conflicts: u64,
    pub malformed: u64,
    pub capacity_rejected: u64,
    pub completed: u64,
    pub parity_recoveries: u64,
    pub message_digest_failures: u64,
    pub evictions: u64,
}

/// What one [`Reassembler::insert`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Stored; assembly still incomplete.
    Accepted {
        received_data: u32,
        needed_data: u32,
        have_parity: bool,
    },
    /// Exact same fragment already held; counted, not re-stored.
    Duplicate,
    /// Assembly already completed earlier; not re-emitted.
    DuplicateCompleted,
    /// Message reassembled and digest-verified. Emitted once.
    Completed {
        slot: u64,
        fec_set_index: u32,
        bytes: Vec<u8>,
        /// True when the single XOR parity fragment rebuilt one
        /// missing data fragment. Never true for >1 missing.
        via_parity: bool,
    },
}

struct Assembly {
    data_count: u32,
    chunk_len: u32,
    message_len: u32,
    message_digest: [u8; 32],
    data: BTreeMap<u32, Vec<u8>>,
    parity: Option<Vec<u8>>,
    buffered_bytes: usize,
}

impl Assembly {
    fn missing(&self) -> Vec<u32> {
        (0..self.data_count)
            .filter(|i| !self.data.contains_key(i))
            .collect()
    }
}

/// Bounded out-of-order reassembly with dedup and repair naming.
///
/// Bounds are hard: at most `max_messages` incomplete assemblies and
/// `max_buffered_bytes` of payload; a fragment that would exceed
/// either is rejected and counted, never evicting an incomplete
/// assembly silently. Completed assemblies leave a bounded tombstone
/// so redelivery is `DuplicateCompleted`, not a second emission;
/// after tombstone eviction a full redelivery would complete again
/// (stated limit, same shape as any bounded dedup window).
pub struct Reassembler {
    max_messages: usize,
    max_buffered_bytes: usize,
    assemblies: BTreeMap<(u64, u32), Assembly>,
    completed_order: std::collections::VecDeque<(u64, u32, [u8; 32])>,
    completed_set: BTreeSet<(u64, u32, [u8; 32])>,
    buffered_bytes: usize,
    stats: FragmentStats,
}

impl Reassembler {
    pub fn new(max_messages: usize, max_buffered_bytes: usize) -> Self {
        Self {
            max_messages: max_messages.clamp(1, 100_000),
            max_buffered_bytes: max_buffered_bytes.clamp(1, 256 * 1024 * 1024),
            assemblies: BTreeMap::new(),
            completed_order: std::collections::VecDeque::new(),
            completed_set: BTreeSet::new(),
            buffered_bytes: 0,
            stats: FragmentStats::default(),
        }
    }

    pub fn stats(&self) -> FragmentStats {
        self.stats
    }

    pub fn incomplete_assemblies(&self) -> usize {
        self.assemblies.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Drops one incomplete assembly (operator recovery after a
    /// conflict/digest failure). Returns whether one existed.
    pub fn forget(&mut self, slot: u64, fec_set_index: u32) -> bool {
        match self.assemblies.remove(&(slot, fec_set_index)) {
            Some(assembly) => {
                self.buffered_bytes -= assembly.buffered_bytes;
                true
            }
            None => false,
        }
    }

    /// Expire up to `n` oldest-slot incomplete assemblies.
    pub fn expire_incomplete(&mut self, n: usize) -> usize {
        let keys: Vec<(u64, u32)> = self.assemblies.keys().take(n).copied().collect();
        let count = keys.len();
        for (slot, fec) in keys {
            self.forget(slot, fec);
        }
        count
    }
    /// Missing data indices for an incomplete assembly, if known.
    pub fn missing(&self, slot: u64, fec_set_index: u32) -> Option<Vec<u32>> {
        self.assemblies
            .get(&(slot, fec_set_index))
            .map(|a| a.missing())
    }

    pub fn insert(&mut self, fragment: &PacketFragment) -> Result<InsertOutcome, FragmentError> {
        if let Err(err) = fragment.validate() {
            self.stats.malformed += 1;
            return Err(err);
        }
        let key = fragment.assembly_key();
        // Tombstone bound to message digest.
        if self
            .completed_set
            .contains(&(key.0, key.1, fragment.message_digest))
        {
            self.stats.duplicate_completed += 1;
            return Ok(InsertOutcome::DuplicateCompleted);
        }
        if !self.assemblies.contains_key(&key) {
            // Byte capacity before creating assembly, so an
            // oversized first fragment leaves no empty assembly.
            if self.buffered_bytes + fragment.payload.len() > self.max_buffered_bytes {
                self.stats.capacity_rejected += 1;
                return Err(FragmentError::Capacity("reassembly buffered bytes"));
            }
            if self.assemblies.len() >= self.max_messages {
                self.stats.capacity_rejected += 1;
                return Err(FragmentError::Capacity("reassembly messages"));
            }
            self.assemblies.insert(
                key,
                Assembly {
                    data_count: fragment.data_count,
                    chunk_len: fragment.chunk_len,
                    message_len: fragment.message_len,
                    message_digest: fragment.message_digest,
                    data: BTreeMap::new(),
                    parity: None,
                    buffered_bytes: 0,
                },
            );
        }
        // Header agreement: one assembly, one shape. A fragment
        // claiming different counts/lengths/digest for the same
        // (slot, fec_set) is a conflict, not a second assembly.
        {
            let assembly = &self.assemblies[&key];
            if assembly.data_count != fragment.data_count
                || assembly.chunk_len != fragment.chunk_len
                || assembly.message_len != fragment.message_len
                || assembly.message_digest != fragment.message_digest
            {
                self.stats.conflicts += 1;
                return Err(FragmentError::Conflict(format!(
                    "header mismatch for slot {} fec_set {}",
                    key.0, key.1
                )));
            }
            let existing: Option<&Vec<u8>> = match fragment.kind {
                FragmentKind::Data => assembly.data.get(&fragment.index),
                FragmentKind::Parity => assembly.parity.as_ref(),
            };
            if let Some(existing) = existing {
                if *existing == fragment.payload {
                    self.stats.duplicates += 1;
                    return Ok(InsertOutcome::Duplicate);
                }
                self.stats.conflicts += 1;
                return Err(FragmentError::Conflict(format!(
                    "index {} already held with different bytes (unauthenticated: first copy wins)",
                    fragment.index
                )));
            }
        }
        if self.buffered_bytes + fragment.payload.len() > self.max_buffered_bytes {
            self.stats.capacity_rejected += 1;
            return Err(FragmentError::Capacity("reassembly buffered bytes"));
        }
        self.buffered_bytes += fragment.payload.len();
        self.stats.accepted += 1;
        let assembly = self.assemblies.get_mut(&key).expect("assembly exists");
        assembly.buffered_bytes += fragment.payload.len();
        match fragment.kind {
            FragmentKind::Data => {
                assembly
                    .data
                    .insert(fragment.index, fragment.payload.clone());
            }
            FragmentKind::Parity => assembly.parity = Some(fragment.payload.clone()),
        }
        self.try_complete(key)
    }

    fn try_complete(&mut self, key: (u64, u32)) -> Result<InsertOutcome, FragmentError> {
        let (bytes, via_parity) = {
            let assembly = &self.assemblies[&key];
            let missing = assembly.missing();
            if missing.is_empty() {
                let mut bytes = Vec::with_capacity(assembly.message_len as usize);
                for i in 0..assembly.data_count {
                    bytes.extend_from_slice(&assembly.data[&i]);
                }
                (Some(bytes), false)
            } else if missing.len() == 1 {
                match &assembly.parity {
                    Some(parity) => {
                        // XOR parity with every present fragment
                        // (zero-padded) rebuilds the missing one.
                        let mut rebuilt = parity.clone();
                        for payload in assembly.data.values() {
                            for (r, b) in rebuilt.iter_mut().zip(payload.iter()) {
                                *r ^= b;
                            }
                        }
                        let missing_index = missing[0];
                        let want = if missing_index + 1 < assembly.data_count {
                            assembly.chunk_len as usize
                        } else {
                            (assembly.message_len - missing_index * assembly.chunk_len) as usize
                        };
                        rebuilt.truncate(want);
                        let mut bytes = Vec::with_capacity(assembly.message_len as usize);
                        for i in 0..assembly.data_count {
                            if i == missing_index {
                                bytes.extend_from_slice(&rebuilt);
                            } else {
                                bytes.extend_from_slice(&assembly.data[&i]);
                            }
                        }
                        (Some(bytes), true)
                    }
                    None => (None, false),
                }
            } else {
                // >1 missing: XOR parity cannot help and no
                // Reed-Solomon is implemented. Repair is the path.
                (None, false)
            }
        };
        let Some(bytes) = bytes else {
            let assembly = &self.assemblies[&key];
            return Ok(InsertOutcome::Accepted {
                received_data: assembly.data.len() as u32,
                needed_data: assembly.data_count,
                have_parity: assembly.parity.is_some(),
            });
        };
        let assembly = self.assemblies.remove(&key).expect("assembly exists");
        self.buffered_bytes -= assembly.buffered_bytes;
        if bytes.len() != assembly.message_len as usize
            || crate::hash::hash_domain(FRAGMENT_MESSAGE_DOMAIN, &[bytes.as_slice()])
                != assembly.message_digest
        {
            // Forged/conflicting fragment poisoned this assembly.
            // Drop it so honest redelivery can restart cleanly.
            self.stats.message_digest_failures += 1;
            return Err(FragmentError::MessageDigestMismatch);
        }
        self.stats.completed += 1;
        if via_parity {
            self.stats.parity_recoveries += 1;
        }
        let tombstone = (key.0, key.1, assembly.message_digest);
        self.completed_order.push_back(tombstone);
        self.completed_set.insert(tombstone);
        while self.completed_order.len() > self.max_messages {
            if let Some(oldest) = self.completed_order.pop_front() {
                self.completed_set.remove(&oldest);
                self.stats.evictions += 1;
            }
        }
        Ok(InsertOutcome::Completed {
            slot: key.0,
            fec_set_index: key.1,
            bytes,
            via_parity,
        })
    }

    /// Repair request naming exactly the missing data indices of one
    /// incomplete assembly (plus parity if not held). `None` for an
    /// unknown or already-completed assembly: unknown shape cannot
    /// name indices, use a probe request instead.
    pub fn repair_request(&self, slot: u64, fec_set_index: u32) -> Option<RepairRequest> {
        let assembly = self.assemblies.get(&(slot, fec_set_index))?;
        Some(RepairRequest {
            slot,
            fec_set_index: Some(fec_set_index),
            kind: RepairKind::MissingFragments,
            missing: assembly.missing(),
            want_parity: assembly.parity.is_none(),
        })
    }

    /// Repair requests for every incomplete assembly, in
    /// deterministic (slot, fec_set) order, bounded by `limit`.
    pub fn repair_requests(&self, limit: usize) -> Vec<RepairRequest> {
        self.assemblies
            .keys()
            .take(limit)
            .filter_map(|&(slot, fec)| self.repair_request(slot, fec))
            .collect()
    }
}

/// Bounded fragment dedup window (the retransmit-side shape:
/// canonical Turbine dedups shreds before forwarding; exact
/// canonical dedup structure is unverified here). FIFO eviction:
/// after eviction a redelivery is no longer recognised as a
/// duplicate — stated limit of any bounded window.
pub struct FragmentDeduper {
    capacity: usize,
    seen: BTreeSet<(u64, u32, u32, FragmentKind)>,
    order: std::collections::VecDeque<(u64, u32, u32, FragmentKind)>,
    stats: FragmentStats,
}

impl FragmentDeduper {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, 1_000_000),
            seen: BTreeSet::new(),
            order: std::collections::VecDeque::new(),
            stats: FragmentStats::default(),
        }
    }

    pub fn stats(&self) -> FragmentStats {
        self.stats
    }

    /// `Ok(true)` = already seen (drop it); `Ok(false)` = first
    /// sighting, now marked. Malformed fragments are rejected and
    /// never marked, so garbage cannot poison the window.
    pub fn check_and_mark(&mut self, fragment: &PacketFragment) -> Result<bool, FragmentError> {
        if let Err(err) = fragment.validate() {
            self.stats.malformed += 1;
            return Err(err);
        }
        let key = fragment.dedup_key();
        if self.seen.contains(&key) {
            self.stats.duplicates += 1;
            return Ok(true);
        }
        self.seen.insert(key);
        self.order.push_back(key);
        self.stats.accepted += 1;
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
                self.stats.evictions += 1;
            }
        }
        Ok(false)
    }
}

/// Repair request shapes. `MissingFragments` is the proven local
/// model; the two probes mirror canonical repair concepts (highest
/// shred / orphan ancestry) that are **unverified** from primary
/// sources here — they exist as request shapes only, and the archive
/// answers them honestly with what it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairKind {
    MissingFragments,
    HighestIndexProbe,
    AncestorProbe,
}

/// One bounded repair request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRequest {
    pub slot: u64,
    pub fec_set_index: Option<u32>,
    pub kind: RepairKind,
    /// Sorted, unique missing data indices (MissingFragments only).
    pub missing: Vec<u32>,
    pub want_parity: bool,
}

impl RepairRequest {
    pub fn highest_index_probe(slot: u64) -> Self {
        Self {
            slot,
            fec_set_index: None,
            kind: RepairKind::HighestIndexProbe,
            missing: Vec::new(),
            want_parity: false,
        }
    }

    pub fn ancestor_probe(slot: u64) -> Self {
        Self {
            slot,
            fec_set_index: None,
            kind: RepairKind::AncestorProbe,
            missing: Vec::new(),
            want_parity: false,
        }
    }

    /// Adversarial-shape validation before an archive spends work:
    /// bounded, sorted, unique indices; shape matches kind.
    pub fn validate(&self) -> Result<(), FragmentError> {
        if self.missing.len() > MAX_REPAIR_INDICES {
            return Err(FragmentError::InvalidRepairRequest(format!(
                "{} indices exceeds cap {MAX_REPAIR_INDICES}",
                self.missing.len()
            )));
        }
        if self.missing.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FragmentError::InvalidRepairRequest(
                "missing indices not strictly sorted/unique".to_string(),
            ));
        }
        if self.missing.iter().any(|&i| i >= MAX_FRAGMENTS_PER_MESSAGE) {
            return Err(FragmentError::InvalidRepairRequest(format!(
                "index at or above cap {MAX_FRAGMENTS_PER_MESSAGE}"
            )));
        }
        match self.kind {
            RepairKind::MissingFragments => {
                if self.fec_set_index.is_none() {
                    return Err(FragmentError::InvalidRepairRequest(
                        "missing-fragments request needs fec_set_index".to_string(),
                    ));
                }
                if self.missing.is_empty() && !self.want_parity {
                    return Err(FragmentError::InvalidRepairRequest(
                        "request asks for nothing".to_string(),
                    ));
                }
            }
            RepairKind::HighestIndexProbe | RepairKind::AncestorProbe => {
                if !self.missing.is_empty() || self.want_parity {
                    return Err(FragmentError::InvalidRepairRequest(
                        "probe requests carry no indices".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Answer to one repair request. `not_found` and `truncated` are
/// explicit: a partial answer never looks complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairResponse {
    pub fragments: Vec<PacketFragment>,
    pub not_found: Vec<u32>,
    pub parity_not_found: bool,
    /// Response bounds cut the answer short; ask again for the rest.
    pub truncated: bool,
    /// Highest (fec_set_index, index) held for the slot, for probes.
    pub highest_held: Option<(u32, u32)>,
    /// Parent slot if known. This archive tracks no ancestry, so
    /// always `None` — stated, not guessed.
    pub ancestor: Option<u64>,
}

/// Bounded fragment archive serving repair requests. Stores first
/// copy per dedup key; a conflicting second copy is counted and
/// rejected (unauthenticated data: first-wins, see module note).
/// Full archive rejects new fragments instead of evicting repair
/// data silently.
pub struct FragmentArchive {
    max_fragments: usize,
    fragments: BTreeMap<(u64, u32, u32, FragmentKind), PacketFragment>,
    stats: FragmentStats,
}

impl FragmentArchive {
    pub fn new(max_fragments: usize) -> Self {
        Self {
            max_fragments: max_fragments.clamp(1, 1_000_000),
            fragments: BTreeMap::new(),
            stats: FragmentStats::default(),
        }
    }

    pub fn stats(&self) -> FragmentStats {
        self.stats
    }

    pub fn len(&self) -> usize {
        self.fragments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fragments.is_empty()
    }

    /// `Ok(true)` stored, `Ok(false)` exact duplicate already held.
    pub fn insert(&mut self, fragment: &PacketFragment) -> Result<bool, FragmentError> {
        if let Err(err) = fragment.validate() {
            self.stats.malformed += 1;
            return Err(err);
        }
        let key = fragment.dedup_key();
        if let Some(existing) = self.fragments.get(&key) {
            if existing == fragment {
                self.stats.duplicates += 1;
                return Ok(false);
            }
            self.stats.conflicts += 1;
            return Err(FragmentError::Conflict(format!(
                "archive already holds different bytes for slot {} fec_set {} index {}",
                key.0, key.1, key.2
            )));
        }
        if self.fragments.len() >= self.max_fragments {
            self.stats.capacity_rejected += 1;
            return Err(FragmentError::Capacity("fragment archive"));
        }
        self.fragments.insert(key, fragment.clone());
        self.stats.accepted += 1;
        Ok(true)
    }

    /// Expire archive fragments for slots below `slot`.
    pub fn expire_before_slot(&mut self, slot: u64) -> usize {
        let before = self.fragments.len();
        self.fragments.retain(|key, _| key.0 >= slot);
        before - self.fragments.len()
    }
    /// Serves one validated request within explicit fragment/byte
    /// response bounds (both clamped to hard caps). Indices the
    /// archive does not hold are named in `not_found`.
    pub fn serve_repair(
        &self,
        request: &RepairRequest,
        max_response_fragments: usize,
        max_response_bytes: usize,
    ) -> Result<RepairResponse, FragmentError> {
        request.validate()?;
        let max_fragments = max_response_fragments.min(MAX_REPAIR_INDICES);
        let max_bytes = max_response_bytes.min(MAX_FRAGMENTED_MESSAGE_BYTES);
        // Range scan over this slot only, not whole archive.
        let highest_held = self
            .fragments
            .range(
                (request.slot, 0, 0, FragmentKind::Data)
                    ..=(request.slot, u32::MAX, u32::MAX, FragmentKind::Parity),
            )
            .map(|(key, _)| (key.1, key.2))
            .max();
        let mut response = RepairResponse {
            fragments: Vec::new(),
            not_found: Vec::new(),
            parity_not_found: false,
            truncated: false,
            highest_held,
            ancestor: None,
        };
        if request.kind != RepairKind::MissingFragments {
            return Ok(response);
        }
        let fec = request.fec_set_index.expect("validated");
        let mut wanted: Vec<(u32, FragmentKind)> = request
            .missing
            .iter()
            .map(|&i| (i, FragmentKind::Data))
            .collect();
        if request.want_parity {
            // Parity index is data_count, which the requester may
            // not need to state: find the held parity fragment for
            // this assembly, whatever its index.
            match self
                .fragments
                .range(
                    (request.slot, fec, 0, FragmentKind::Data)
                        ..=(request.slot, fec, u32::MAX, FragmentKind::Parity),
                )
                .find(|(key, _)| key.3 == FragmentKind::Parity)
                .map(|(key, _)| key.2)
            {
                Some(parity_index) => wanted.push((parity_index, FragmentKind::Parity)),
                None => response.parity_not_found = true,
            }
        }
        let mut bytes = 0usize;
        for (index, kind) in wanted {
            match self.fragments.get(&(request.slot, fec, index, kind)) {
                Some(fragment) => {
                    if response.fragments.len() >= max_fragments
                        || bytes + fragment.payload.len() > max_bytes
                    {
                        response.truncated = true;
                        continue;
                    }
                    bytes += fragment.payload.len();
                    response.fragments.push(fragment.clone());
                }
                None => {
                    if kind == FragmentKind::Data {
                        response.not_found.push(index);
                    } else {
                        response.parity_not_found = true;
                    }
                }
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{sim_account, sim_tx};

    fn genesis() -> Vec<(AccountId, u64)> {
        (1..=4).map(|n| (sim_account(n), 1_000)).collect()
    }

    fn batch(batch_id: u64, start_seq: u64, count: u64) -> BatchMessage {
        BatchMessage {
            batch_id,
            txs: (0..count)
                .map(|i| {
                    let seq = start_seq + i;
                    sim_tx(
                        seq,
                        sim_account(1 + (seq % 4)),
                        sim_account(1 + ((seq + 1) % 4)),
                        10,
                    )
                })
                .collect(),
        }
    }

    fn start_node(node_id: NodeId) -> NodeHandle {
        let mut config = NodeConfig::new(node_id, genesis());
        config.inbound_queue_cap = 64;
        config.io_timeout = Duration::from_secs(2);
        config.idle_timeout = Duration::from_secs(10);
        config.trusted_producer_ids = [0, 1, 2].into_iter().filter(|id| *id != node_id).collect();
        NodeRuntime::start(config).expect("node starts on ephemeral loopback port")
    }

    fn connect(handle: &NodeHandle, my_id: NodeId) -> PeerConnection {
        PeerConnection::connect(handle.local_addr(), my_id, Duration::from_secs(2))
            .expect("handshake succeeds")
    }

    #[test]
    fn lock_recover_survives_poisoning() {
        // A thread panicking while holding a runtime mutex must
        // not cascade: later locks recover the plain data instead
        // of panicking (status/shutdown stay usable).
        let mutex = Arc::new(Mutex::new(vec![1u64, 2]));
        let poisoner = {
            let mutex = Arc::clone(&mutex);
            std::thread::spawn(move || {
                let mut guard = mutex.lock().unwrap();
                guard.push(3);
                panic!("poison the mutex");
            })
        };
        assert!(poisoner.join().is_err());
        assert!(mutex.lock().is_err(), "mutex is poisoned");
        assert_eq!(*lock_recover(&mutex), vec![1, 2, 3]);
        lock_recover(&mutex).push(4);
        assert_eq!(*lock_recover(&mutex), vec![1, 2, 3, 4]);
    }

    /// Headline test: 3 real nodes on ephemeral localhost ports.
    /// Leader executes batches, followers sync via state diffs fetched
    /// over the wire; roots end identical. Then a duplicate batch is
    /// counted and not double-applied, a gap is detected and healed
    /// by diff resync, and oversized/malformed frames are rejected
    /// without disturbing the node.
    #[test]
    fn three_nodes_sync_batches_identical_roots_duplicate_and_oversized() {
        let nodes: Vec<NodeHandle> = (0..3).map(start_node).collect();
        // Ephemeral ports: distinct, loopback, actually bound.
        let addrs: Vec<SocketAddr> = nodes.iter().map(|n| n.local_addr()).collect();
        assert!(addrs.iter().all(|a| a.ip().is_loopback() && a.port() != 0));
        assert_ne!(addrs[0], addrs[1]);
        assert_ne!(addrs[1], addrs[2]);

        let mut leader = connect(&nodes[0], 100);
        let mut follower1 = connect(&nodes[1], 100);
        let mut follower2 = connect(&nodes[2], 100);
        assert_eq!(leader.peer_node_id(), 0);
        assert_eq!(follower1.peer_node_id(), 1);
        assert_eq!(follower2.peer_node_id(), 2);
        // Same genesis => same root at handshake, height 0.
        assert_eq!(leader.peer_snapshot_at_connect().0, 0);
        assert_eq!(
            leader.peer_snapshot_at_connect().1,
            follower1.peer_snapshot_at_connect().1
        );

        // 5 batches: leader executes, followers apply the diff the
        // leader retained, fetched over a second socket round trip.
        let mut last_batch = None;
        for batch_id in 0..5u64 {
            let b = batch(batch_id, batch_id * 10, 8);
            let ack = leader.send_batch(&b).unwrap();
            assert_eq!(ack.outcome, AckOutcome::Applied);
            assert_eq!(ack.next_batch, batch_id + 1);
            let diff = leader.query_diff(batch_id).unwrap();
            assert_eq!(diff.producer, 0);
            assert_eq!(diff.root_after, ack.root);
            assert_eq!(diff.committed_tx_ids.len(), 8);
            for follower in [&mut follower1, &mut follower2] {
                let ack = follower.send_diff(&diff).unwrap();
                assert_eq!(ack.outcome, AckOutcome::Applied);
                assert_eq!(ack.root, diff.root_after);
            }
            last_batch = Some(b);
        }
        let last_batch = last_batch.unwrap();

        let verification =
            verify_identical_roots(&mut [&mut leader, &mut follower1, &mut follower2][..]).unwrap();
        assert_eq!(verification.label, NET_SIMULATION_LABEL);
        assert!(verification.all_identical, "{verification:?}");
        assert!(
            verification
                .reports
                .iter()
                .all(|r| r.next_batch == 5 && r.applied_batches == 5 && r.committed_txs == 40)
        );
        let synced_root = verification.reports[0].root;

        // Duplicate batch to the leader and duplicate diff to a
        // follower: counted, acked Duplicate, root/height unchanged
        // (balances prove no double-apply: root would move).
        let dup_ack = leader.send_batch(&last_batch).unwrap();
        assert_eq!(dup_ack.outcome, AckOutcome::Duplicate);
        assert_eq!(dup_ack.next_batch, 5);
        assert_eq!(dup_ack.root, synced_root);
        let last_diff = leader.query_diff(4).unwrap();
        let dup_ack = follower1.send_diff(&last_diff).unwrap();
        assert_eq!(dup_ack.outcome, AckOutcome::Duplicate);
        assert_eq!(dup_ack.root, synced_root);
        assert_eq!(nodes[0].status().duplicate_batches, 1);
        assert_eq!(nodes[1].status().duplicate_batches, 1);
        assert_eq!(nodes[1].status().committed_txs, 40);

        // Gap/drop detection + heal: batches 5,6,7 execute on the
        // leader and follower1; follower2 receives only batch 7's
        // diff, which must buffer behind the missing batch 5.
        let mut diff7 = None;
        for batch_id in 5..8u64 {
            let b = batch(batch_id, batch_id * 10, 8);
            assert_eq!(leader.send_batch(&b).unwrap().outcome, AckOutcome::Applied);
            let diff = leader.query_diff(batch_id).unwrap();
            assert_eq!(
                follower1.send_diff(&diff).unwrap().outcome,
                AckOutcome::Applied
            );
            if batch_id == 7 {
                diff7 = Some(diff);
            }
        }
        let gap_ack = follower2.send_diff(&diff7.unwrap()).unwrap();
        assert_eq!(gap_ack.outcome, AckOutcome::Buffered);
        assert_eq!(gap_ack.next_batch, 5);
        let lagging = follower2.query_root().unwrap();
        assert_eq!(lagging.next_batch, 5);
        assert_eq!(lagging.buffered_batches, 1);
        assert_eq!(lagging.missing_batch, Some(5));
        assert_eq!(lagging.root, synced_root, "buffered batch not applied");

        // Resync sends only the missing 5 and 6; buffered 7 drains.
        let sync = sync_missing_diffs(&mut leader, &mut follower2, 8).unwrap();
        assert!(sync.complete, "{sync:?}");
        assert_eq!(sync.diffs_sent, 2);
        assert_eq!(sync.final_next_batch, 8);
        let verification =
            verify_identical_roots(&mut [&mut leader, &mut follower1, &mut follower2][..]).unwrap();
        assert!(verification.all_identical, "{verification:?}");
        assert!(verification.reports.iter().all(|r| r.next_batch == 8));
        let final_root = verification.reports[0].root;
        assert_ne!(final_root, synced_root);

        // Oversized frame: handshake properly, then declare a payload
        // one byte over the hard cap and send nothing else. The node
        // must reject from the header, count it, close, and stay up.
        {
            let mut raw = TcpStream::connect(nodes[2].local_addr()).unwrap();
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let hello = encode_frame(&NetMessage::Hello { node_id: 200 }).unwrap();
            raw.write_all(&hello).unwrap();
            let mut decoder = FrameDecoder::new();
            let mut buf = [0u8; 4096];
            let hello_ack = loop {
                if let Some(msg) = decoder.try_next(MAX_FRAME_BYTES).unwrap() {
                    break msg;
                }
                let n = raw.read(&mut buf).unwrap();
                assert!(n > 0, "connection closed during handshake");
                decoder.push(&buf[..n]);
            };
            assert!(matches!(hello_ack, NetMessage::HelloAck { node_id: 2, .. }));
            let declared = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
            raw.write_all(&declared).unwrap();
            // Server replies Error{Oversized} best-effort, then closes.
            let saw_error_or_eof = loop {
                match decoder.try_next(MAX_FRAME_BYTES) {
                    Ok(Some(NetMessage::Error { code, .. })) => {
                        assert_eq!(code, error_code::OVERSIZED);
                        break true;
                    }
                    Ok(Some(other)) => panic!("unexpected reply {other:?}"),
                    Ok(None) => match raw.read(&mut buf) {
                        Ok(0) => {
                            break true;
                        }
                        Ok(n) => decoder.push(&buf[..n]),
                        Err(_) => {
                            break true;
                        }
                    },
                    Err(_) => {
                        break true;
                    }
                }
            };
            assert!(saw_error_or_eof);
        }
        let status = nodes[2].wait_until(Duration::from_secs(2), |s| s.oversized_frames == 1);
        assert_eq!(status.oversized_frames, 1);
        assert_eq!(status.next_batch, 8);
        assert_eq!(status.root, final_root);

        // Malformed frame: valid length, garbage payload (bad
        // version). Counted, connection closed, node unaffected.
        {
            let mut raw = TcpStream::connect(nodes[2].local_addr()).unwrap();
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let payload = [0xFFu8, 0xFF, 0x01, 0x02];
            raw.write_all(&(payload.len() as u32).to_be_bytes())
                .unwrap();
            raw.write_all(&payload).unwrap();
            let mut buf = [0u8; 4096];
            let _ = raw.read(&mut buf); // Error frame or EOF; either is a rejection.
        }
        let status = nodes[2].wait_until(Duration::from_secs(2), |s| s.malformed_frames == 1);
        assert_eq!(status.malformed_frames, 1);
        assert_eq!(status.root, final_root);

        // Node still fully functional on the original connection.
        let report = follower2.query_root().unwrap();
        assert_eq!(report.next_batch, 8);
        assert_eq!(report.root, final_root);
        assert_eq!(report.oversized_frames, 1);
        assert_eq!(report.malformed_frames, 1);

        leader.close();
        follower1.close();
        follower2.close();
        for node in nodes {
            node.shutdown();
        }
    }

    #[test]
    fn replicated_distribution_and_duplicate_fanout() {
        let nodes: Vec<NodeHandle> = (0..3).map(start_node).collect();
        let mut peers: Vec<PeerConnection> = nodes.iter().map(|n| connect(n, 100)).collect();
        for batch_id in 0..3u64 {
            let report = distribute_batch(&mut peers, &batch(batch_id, batch_id * 10, 6));
            assert_eq!(report.label, NET_SIMULATION_LABEL);
            assert_eq!(
                (
                    report.attempted,
                    report.applied,
                    report.duplicates,
                    report.timeouts
                ),
                (3, 3, 0, 0),
                "{report:?}"
            );
            assert!(report.errors.is_empty());
        }
        // Re-fanout of an applied batch: all duplicates, none applied.
        let report = distribute_batch(&mut peers, &batch(2, 20, 6));
        assert_eq!((report.applied, report.duplicates), (0, 3));
        let mut refs: Vec<&mut PeerConnection> = peers.iter_mut().collect();
        let verification = verify_identical_roots(&mut refs).unwrap();
        assert!(verification.all_identical);
        assert!(
            verification
                .reports
                .iter()
                .all(|r| r.next_batch == 3 && r.duplicate_batches == 1)
        );
        for peer in peers {
            peer.close();
        }
        for node in nodes {
            node.shutdown();
        }
    }

    #[test]
    fn handshake_required_and_duplicate_peer_rejected() {
        let node = start_node(0);
        // Batch as first frame: rejected, counted.
        {
            let mut raw = TcpStream::connect(node.local_addr()).unwrap();
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.write_all(&encode_frame(&NetMessage::Batch(batch(0, 0, 1))).unwrap())
                .unwrap();
            let mut buf = [0u8; 4096];
            let n = raw.read(&mut buf).unwrap_or(0);
            if n > 0 {
                let mut decoder = FrameDecoder::new();
                decoder.push(&buf[..n]);
                match decoder.try_next(MAX_FRAME_BYTES).unwrap() {
                    Some(NetMessage::Error { code, .. }) => {
                        assert_eq!(code, error_code::HANDSHAKE_REQUIRED)
                    }
                    other => panic!("expected handshake error, got {other:?}"),
                }
            }
        }
        let status = node.wait_until(Duration::from_secs(2), |s| s.handshake_rejected == 1);
        assert_eq!(status.handshake_rejected, 1);
        assert_eq!(status.next_batch, 0);

        // Second live connection claiming the same node id: rejected.
        let first = connect(&node, 100);
        let second = PeerConnection::connect(node.local_addr(), 100, Duration::from_secs(2));
        match second {
            Err(NetError::PeerError { code, .. }) => {
                assert_eq!(code, error_code::DUPLICATE_PEER)
            }
            Err(other) => panic!("expected duplicate-peer error, got {other}"),
            Ok(_) => panic!("duplicate peer id must be rejected"),
        }
        // Claiming the server's own id: also rejected.
        let selfish = PeerConnection::connect(node.local_addr(), 0, Duration::from_secs(2));
        assert!(matches!(
            selfish,
            Err(NetError::PeerError {
                code: error_code::DUPLICATE_PEER,
                ..
            })
        ));
        first.close();
        node.shutdown();
    }

    #[test]
    fn root_mismatch_diff_rejected_not_applied_then_corrected() {
        let leader_node = start_node(0);
        let follower_node = start_node(1);
        let mut leader = connect(&leader_node, 100);
        let mut follower = connect(&follower_node, 100);
        let genesis_root = follower.query_root().unwrap().root;

        leader.send_batch(&batch(0, 0, 4)).unwrap();
        let mut diff = leader.query_diff(0).unwrap();
        let good_root = diff.root_after;
        diff.root_after = [9u8; 32];
        let ack = follower.send_diff(&diff).unwrap();
        assert_eq!(ack.outcome, AckOutcome::RejectedRootMismatch);
        assert_eq!(ack.next_batch, 0);
        assert_eq!(ack.root, genesis_root);
        let status = follower_node.status();
        assert_eq!(status.root_mismatches, 1);
        assert_eq!(status.applied_batches, 0);

        // Corrected diff still lands (rejection did not consume it).
        diff.root_after = good_root;
        let ack = follower.send_diff(&diff).unwrap();
        assert_eq!(ack.outcome, AckOutcome::Applied);
        assert_eq!(ack.root, good_root);
        leader.close();
        follower.close();
        leader_node.shutdown();
        follower_node.shutdown();
    }

    #[test]
    fn ack_timeout_and_idle_timeout_are_counted() {
        // Silent listener: accepts, never replies. Handshake must
        // time out with the configured deadline, not hang.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(600));
            drop(stream);
        });
        let started = Instant::now();
        let result = PeerConnection::connect(addr, 100, Duration::from_millis(150));
        assert!(
            matches!(result, Err(NetError::Timeout { .. })),
            "expected handshake timeout"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        accept_thread.join().unwrap();

        // Idle node connection: closed and counted after idle_timeout.
        let mut config = NodeConfig::new(0, genesis());
        config.io_timeout = Duration::from_secs(2);
        config.idle_timeout = Duration::from_millis(200);
        let node = NodeRuntime::start(config).unwrap();
        let mut peer = connect(&node, 100);
        let status = node.wait_until(Duration::from_secs(3), |s| s.idle_timeouts == 1);
        assert_eq!(status.idle_timeouts, 1);
        // The poisoned/closed connection now fails instead of hanging.
        assert!(peer.query_root().is_err());
        node.shutdown();
    }

    #[test]
    fn non_loopback_bind_and_bad_config_rejected() {
        let mut config = NodeConfig::new(0, genesis());
        config.bind_addr = SocketAddr::from(([192, 0, 2, 1], 0));
        assert!(matches!(
            NodeRuntime::start(config),
            Err(NetError::NonLoopbackBind(_))
        ));
        let mut config = NodeConfig::new(0, genesis());
        config.inbound_queue_cap = 0;
        assert!(matches!(
            NodeRuntime::start(config),
            Err(NetError::InvalidConfig(_))
        ));
        let config = NodeConfig::new(0, vec![(sim_account(1), 1), (sim_account(1), 2)]);
        assert!(matches!(
            NodeRuntime::start(config),
            Err(NetError::DuplicateGenesisAccount(_))
        ));
    }

    #[test]
    fn frame_codec_roundtrip_and_rejection() {
        let b = batch(3, 30, 5);
        let frame = encode_frame(&NetMessage::Batch(b.clone())).unwrap();
        let mut decoder = FrameDecoder::new();
        // Byte-at-a-time feeding: partial frames are retained.
        let mut decoded = None;
        for byte in &frame {
            decoder.push(&[*byte]);
            if let Some(msg) = decoder.try_next(MAX_FRAME_BYTES).unwrap() {
                decoded = Some(msg);
            }
        }
        assert_eq!(decoded, Some(NetMessage::Batch(b)));

        // Oversized declared length rejected from the header alone.
        let mut decoder = FrameDecoder::new();
        decoder.push(&(MAX_FRAME_BYTES as u32 + 1).to_be_bytes());
        assert!(matches!(
            decoder.try_next(MAX_FRAME_BYTES),
            Err(NetError::OversizedFrame { .. })
        ));
        // Zero-length payload is malformed.
        let mut decoder = FrameDecoder::new();
        decoder.push(&0u32.to_be_bytes());
        assert!(matches!(
            decoder.try_next(MAX_FRAME_BYTES),
            Err(NetError::Malformed(_))
        ));
        // Trailing bytes after a valid message are malformed.
        let mut payload = encode_payload(&NetMessage::RootQuery).unwrap();
        payload.push(0);
        assert!(matches!(
            decode_payload(&payload),
            Err(NetError::Malformed(_))
        ));
        // Unknown kind / version are malformed.
        assert!(matches!(
            decode_payload(&[PROTOCOL_VERSION, 99]),
            Err(NetError::Malformed(_))
        ));
        assert!(matches!(
            decode_payload(&[99, KIND_ROOT_QUERY]),
            Err(NetError::Malformed(_))
        ));
        // Diff whose classification does not cover its tx_ids.
        let bad_diff = StateDiffMessage {
            batch_id: 0,
            producer: 0,
            tx_ids: vec![[1u8; 32], [2u8; 32]],
            committed_tx_ids: vec![[1u8; 32]],
            failed_tx_ids: vec![],
            duplicate_tx_ids: vec![],
            writes: vec![],
            root_after: [0u8; 32],
        };
        assert!(matches!(
            encode_frame(&NetMessage::StateDiff(bad_diff)),
            Err(NetError::Malformed(_))
        ));
        // Frame cap enforced on encode.
        assert!(matches!(
            encode_frame_with_cap(&NetMessage::Batch(batch(0, 0, 100)), 128),
            Err(NetError::OversizedFrame { .. })
        ));
    }

    // ---- shred-like fragmentation / reassembly / repair ----

    fn frag_msg(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn fragment_reassemble_out_of_order_with_dedup() {
        let message = frag_msg(2_500);
        let fragments = fragment_message(42, 0, &message, 1_024, 1).unwrap();
        assert_eq!(fragments.len(), 4); // 3 data + 1 parity
        assert_eq!(fragments[3].kind, FragmentKind::Parity);
        assert_eq!(fragments[3].index, 3);
        assert!(fragments.iter().all(|f| f.validate().is_ok()));
        assert!(
            fragments[..3]
                .iter()
                .all(|f| f.payload.len() <= MAX_SHRED_PAYLOAD_BYTES)
        );

        let mut reassembler = Reassembler::new(8, 1 << 20);
        // Out of order, parity withheld: completes from data alone.
        for fragment in [&fragments[2], &fragments[0]] {
            assert!(matches!(
                reassembler.insert(fragment).unwrap(),
                InsertOutcome::Accepted { .. }
            ));
        }
        // Exact duplicate: counted, not re-stored.
        assert_eq!(
            reassembler.insert(&fragments[0]).unwrap(),
            InsertOutcome::Duplicate
        );
        assert_eq!(reassembler.missing(42, 0), Some(vec![1]));
        match reassembler.insert(&fragments[1]).unwrap() {
            InsertOutcome::Completed {
                slot,
                bytes,
                via_parity,
                ..
            } => {
                assert_eq!(slot, 42);
                assert_eq!(bytes, message);
                assert!(!via_parity);
            }
            other => panic!("expected completion, got {other:?}"),
        }
        // Redelivery after completion is not re-emitted.
        assert_eq!(
            reassembler.insert(&fragments[1]).unwrap(),
            InsertOutcome::DuplicateCompleted
        );
        assert_eq!(reassembler.incomplete_assemblies(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
        let stats = reassembler.stats();
        assert_eq!((stats.completed, stats.duplicates), (1, 1));
    }

    #[test]
    fn xor_parity_recovers_exactly_one_missing_never_two() {
        let message = frag_msg(300);
        let fragments = fragment_message(7, 2, &message, 100, 1).unwrap();
        assert_eq!(fragments.len(), 4);
        // Drop data index 1; parity rebuilds it.
        let mut reassembler = Reassembler::new(8, 1 << 20);
        let mut completed = None;
        for fragment in [&fragments[0], &fragments[2], &fragments[3]] {
            if let InsertOutcome::Completed {
                bytes, via_parity, ..
            } = reassembler.insert(fragment).unwrap()
            {
                completed = Some((bytes, via_parity));
            }
        }
        assert_eq!(completed, Some((message.clone(), true)));
        assert_eq!(reassembler.stats().parity_recoveries, 1);

        // Drop two data fragments: parity must NOT complete it.
        let mut reassembler = Reassembler::new(8, 1 << 20);
        for fragment in [&fragments[0], &fragments[3]] {
            assert!(matches!(
                reassembler.insert(fragment).unwrap(),
                InsertOutcome::Accepted { .. }
            ));
        }
        assert_eq!(reassembler.missing(7, 2), Some(vec![1, 2]));
        let request = reassembler.repair_request(7, 2).unwrap();
        assert_eq!(request.missing, vec![1, 2]);
        assert!(!request.want_parity, "parity already held");
        assert_eq!(reassembler.stats().completed, 0);
    }

    #[test]
    fn fragment_bounds_and_unsupported_parity_rejected() {
        assert_eq!(
            fragment_message(1, 0, &[], 100, 0),
            Err(FragmentError::EmptyMessage)
        );
        assert!(matches!(
            fragment_message(1, 0, b"x", 0, 0),
            Err(FragmentError::InvalidChunkLen(0))
        ));
        assert!(matches!(
            fragment_message(1, 0, b"x", MAX_SHRED_PAYLOAD_BYTES + 1, 0),
            Err(FragmentError::InvalidChunkLen(_))
        ));
        // Reed-Solomon-scale parity is rejected, not approximated.
        assert_eq!(
            fragment_message(1, 0, &frag_msg(3200), 100, 32),
            Err(FragmentError::UnsupportedParityCount(32))
        );
        let big = vec![0u8; MAX_FRAGMENTED_MESSAGE_BYTES + 1];
        assert!(matches!(
            fragment_message(1, 0, &big, 1_024, 0),
            Err(FragmentError::MessageTooLarge { .. })
        ));
        // Tiny chunks over a large message exceed the fragment cap.
        assert!(matches!(
            fragment_message(1, 0, &frag_msg(2_000), 1, 0),
            Err(FragmentError::TooManyFragments { .. })
        ));
    }

    #[test]
    fn fragment_packet_codec_strict_adversarial() {
        let fragments = fragment_message(9, 1, &frag_msg(250), 100, 1).unwrap();
        for fragment in &fragments {
            let packet = encode_fragment_packet(fragment).unwrap();
            assert_eq!(
                packet.len(),
                FRAGMENT_PACKET_HEADER_BYTES + fragment.payload.len()
            );
            assert_eq!(decode_fragment_packet(&packet).unwrap(), *fragment);
        }
        let packet = encode_fragment_packet(&fragments[0]).unwrap();
        // Truncated, trailing, bad version/kind, tampered payload.
        assert!(decode_fragment_packet(&packet[..packet.len() - 1]).is_err());
        let mut trailing = packet.clone();
        trailing.push(0);
        assert!(decode_fragment_packet(&trailing).is_err());
        let mut bad_version = packet.clone();
        bad_version[0] = 99;
        assert!(decode_fragment_packet(&bad_version).is_err());
        let mut bad_kind = packet.clone();
        bad_kind[1] = 7;
        assert!(decode_fragment_packet(&bad_kind).is_err());
        let mut tampered = packet.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert_eq!(
            decode_fragment_packet(&tampered),
            Err(FragmentError::DigestMismatch)
        );
        // Oversized packet rejected on length alone.
        let oversized = vec![0u8; FRAGMENT_PACKET_HEADER_BYTES + MAX_SHRED_PAYLOAD_BYTES + 1];
        assert!(decode_fragment_packet(&oversized).is_err());
        assert!(decode_fragment_packet(&[]).is_err());
    }

    #[test]
    fn reassembler_adversarial_conflicts_forgery_and_capacity() {
        let message = frag_msg(200);
        let fragments = fragment_message(5, 0, &message, 100, 0).unwrap();
        let mut reassembler = Reassembler::new(2, 1 << 20);
        reassembler.insert(&fragments[0]).unwrap();

        // Same index, different bytes, digest recomputed (forgery is
        // possible: unauthenticated). First copy wins, counted.
        let mut forged = fragments[0].clone();
        forged.payload[0] ^= 1;
        forged.digest = forged.compute_digest();
        assert!(matches!(
            reassembler.insert(&forged),
            Err(FragmentError::Conflict(_))
        ));
        // Different header shape for same assembly: conflict.
        let other = fragment_message(5, 0, &frag_msg(150), 100, 0).unwrap();
        assert!(matches!(
            reassembler.insert(&other[1]),
            Err(FragmentError::Conflict(_))
        ));
        // Malformed (digest not recomputed): rejected, counted.
        let mut malformed = fragments[1].clone();
        malformed.payload[0] ^= 1;
        assert_eq!(
            reassembler.insert(&malformed),
            Err(FragmentError::DigestMismatch)
        );
        assert_eq!(reassembler.stats().conflicts, 2);
        assert_eq!(reassembler.stats().malformed, 1);
        // Honest completion still works after the attacks.
        assert!(matches!(
            reassembler.insert(&fragments[1]).unwrap(),
            InsertOutcome::Completed { .. }
        ));

        // Forged first fragment poisons assembly; digest failure at
        // completion drops it so honest redelivery restarts clean.
        let mut reassembler = Reassembler::new(2, 1 << 20);
        reassembler.insert(&forged).unwrap();
        assert_eq!(
            reassembler.insert(&fragments[1]),
            Err(FragmentError::MessageDigestMismatch)
        );
        assert_eq!(reassembler.incomplete_assemblies(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
        reassembler.insert(&fragments[0]).unwrap();
        match reassembler.insert(&fragments[1]).unwrap() {
            InsertOutcome::Completed { bytes, .. } => assert_eq!(bytes, message),
            other => panic!("expected completion, got {other:?}"),
        }

        // Capacity: assembly-count and buffered-byte bounds reject
        // and count, without evicting the held assembly.
        let mut reassembler = Reassembler::new(1, 150);
        reassembler.insert(&fragments[0]).unwrap();
        let other_slot = fragment_message(6, 0, &message, 100, 0).unwrap();
        assert!(matches!(
            reassembler.insert(&other_slot[0]),
            Err(FragmentError::Capacity(_))
        ));
        assert!(matches!(
            reassembler.insert(&fragments[1]),
            Err(FragmentError::Capacity(_))
        ));
        assert_eq!(reassembler.stats().capacity_rejected, 2);
        assert_eq!(reassembler.missing(5, 0), Some(vec![1]));
        assert!(reassembler.forget(5, 0));
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn repair_request_and_archive_roundtrip_bounded() {
        let message = frag_msg(450);
        let fragments = fragment_message(11, 3, &message, 100, 1).unwrap();
        let mut archive = FragmentArchive::new(16);
        for fragment in &fragments {
            assert!(archive.insert(fragment).unwrap());
        }
        assert!(!archive.insert(&fragments[0]).unwrap(), "duplicate");
        let mut conflict = fragments[0].clone();
        conflict.payload[0] ^= 1;
        conflict.digest = conflict.compute_digest();
        assert!(matches!(
            archive.insert(&conflict),
            Err(FragmentError::Conflict(_))
        ));

        // Receiver holds 0 and 3 only; repair names 1,2,4 + parity.
        let mut reassembler = Reassembler::new(8, 1 << 20);
        reassembler.insert(&fragments[0]).unwrap();
        reassembler.insert(&fragments[3]).unwrap();
        let request = reassembler.repair_request(11, 3).unwrap();
        assert_eq!(request.missing, vec![1, 2, 4]);
        assert!(request.want_parity);
        let response = archive.serve_repair(&request, 16, 1 << 20).unwrap();
        assert_eq!(response.fragments.len(), 4); // 3 data + parity
        assert!(response.not_found.is_empty() && !response.truncated);
        let mut completed = None;
        for fragment in &response.fragments {
            if let InsertOutcome::Completed { bytes, .. } = reassembler.insert(fragment).unwrap() {
                completed = Some(bytes);
            }
        }
        assert_eq!(completed, Some(message));

        // Bounded response: truncation is explicit, never silent.
        let response = archive.serve_repair(&request, 2, 1 << 20).unwrap();
        assert_eq!(response.fragments.len(), 2);
        assert!(response.truncated);
        // Unknown indices are named not_found.
        let unknown = RepairRequest {
            slot: 11,
            fec_set_index: Some(3),
            kind: RepairKind::MissingFragments,
            missing: vec![9],
            want_parity: false,
        };
        let response = archive.serve_repair(&unknown, 16, 1 << 20).unwrap();
        assert_eq!(response.not_found, vec![9]);
        assert!(response.fragments.is_empty());
        // Probes: highest held is reported; ancestry honestly unknown.
        let probe = archive
            .serve_repair(&RepairRequest::highest_index_probe(11), 16, 1 << 20)
            .unwrap();
        assert_eq!(probe.highest_held, Some((3, 5)));
        let probe = archive
            .serve_repair(&RepairRequest::ancestor_probe(11), 16, 1 << 20)
            .unwrap();
        assert_eq!(probe.ancestor, None);
    }

    #[test]
    fn repair_request_adversarial_shapes_rejected() {
        let archive = FragmentArchive::new(4);
        let bad = [
            // Unsorted / duplicate indices.
            RepairRequest {
                slot: 1,
                fec_set_index: Some(0),
                kind: RepairKind::MissingFragments,
                missing: vec![2, 2],
                want_parity: false,
            },
            // Asks for nothing.
            RepairRequest {
                slot: 1,
                fec_set_index: Some(0),
                kind: RepairKind::MissingFragments,
                missing: vec![],
                want_parity: false,
            },
            // Missing fec_set_index.
            RepairRequest {
                slot: 1,
                fec_set_index: None,
                kind: RepairKind::MissingFragments,
                missing: vec![0],
                want_parity: false,
            },
            // Index at cap.
            RepairRequest {
                slot: 1,
                fec_set_index: Some(0),
                kind: RepairKind::MissingFragments,
                missing: vec![MAX_FRAGMENTS_PER_MESSAGE],
                want_parity: false,
            },
            // Probe carrying indices.
            RepairRequest {
                slot: 1,
                fec_set_index: None,
                kind: RepairKind::HighestIndexProbe,
                missing: vec![0],
                want_parity: false,
            },
        ];
        for request in &bad {
            assert!(
                matches!(
                    archive.serve_repair(request, 16, 1 << 20),
                    Err(FragmentError::InvalidRepairRequest(_))
                ),
                "{request:?}"
            );
        }
        // Oversized index list rejected before serving work.
        let huge = RepairRequest {
            slot: 1,
            fec_set_index: Some(0),
            kind: RepairKind::MissingFragments,
            missing: (0..=MAX_REPAIR_INDICES as u32).collect(),
            want_parity: false,
        };
        assert!(archive.serve_repair(&huge, 16, 1 << 20).is_err());
    }

    #[test]
    fn fragment_deduper_bounded_window() {
        let fragments = fragment_message(3, 0, &frag_msg(250), 100, 1).unwrap();
        let mut deduper = FragmentDeduper::new(2);
        assert!(!deduper.check_and_mark(&fragments[0]).unwrap());
        assert!(deduper.check_and_mark(&fragments[0]).unwrap());
        assert!(!deduper.check_and_mark(&fragments[1]).unwrap());
        assert!(!deduper.check_and_mark(&fragments[2]).unwrap());
        // Capacity 2: fragment 0 evicted, redelivery passes again
        // (stated bounded-window limit), eviction counted.
        assert!(!deduper.check_and_mark(&fragments[0]).unwrap());
        assert_eq!(deduper.stats().evictions, 2);
        assert_eq!(deduper.stats().duplicates, 1);
        // Malformed fragments never enter the window.
        let mut malformed = fragments[3].clone();
        malformed.payload[0] ^= 1;
        assert!(deduper.check_and_mark(&malformed).is_err());
        assert!(!deduper.check_and_mark(&fragments[3]).unwrap());
    }
}

// ---------------------------------------------------------------------
// Canonical-compatibility subset: shred wire shape, gossip framing,
// Turbine tree indexing (research-backed model, NOT wire-compatible
// proof). See docs/ARCHITECTURE.md for sources and limits.
//
// What this section is: a strict *parser/validator* for the chained-
// Merkle shred layout and the SIMD-0504 structural checks, a Merkle
// root reconstruction following the published leaf/node domain
// strings, a leader-signature check over that root, an FEC-set
// consistency check, a gossip datagram discriminant classifier, and
// pure Turbine layer-index arithmetic. What it is not: proof of
// compatibility with Agave/Firedancer. SIMD-0504 is a proposal
// (feature-gated, status Review when checked 2026-12-16), the byte
// layout below comes from secondary/protocol-spec sources that must
// be differentially tested against a pinned Agave `solana-ledger`
// before any canonical claim, and no socket here speaks to a peer.
// ---------------------------------------------------------------------

/// Label for every result from the canonical-compatibility subset.
pub const CANONICAL_NET_LABEL: &str = "canonical-shaped shred/gossip/Turbine model only: \
    structural checks per SIMD-0504 proposal, not proven Agave-compatible, no peer contacted";

/// SIMD-0504 `MAX_SHREDS_PER_SLOT` (proposal constant, 2^15).
pub const MAX_SHREDS_PER_SLOT: u32 = 32_768;
/// Fixed FEC set shape enforced by SIMD-0317 / SIMD-0504: 32 + 32.
pub const FEC_DATA_SHREDS: u16 = 32;
/// Fixed FEC set shape enforced by SIMD-0317 / SIMD-0504: 32 + 32.
pub const FEC_CODING_SHREDS: u16 = 32;
/// Merkle height of the fixed 64-leaf FEC tree (SIMD-0504 check 7).
pub const SHRED_MERKLE_HEIGHT: u8 = 6;
/// Bytes per truncated Merkle proof entry.
pub const SHRED_PROOF_ENTRY_BYTES: usize = 20;
/// Common shred header: signature[64] variant slot index version fec.
pub const SHRED_COMMON_HEADER_BYTES: usize = 83;
/// Data shred header total (common + parent_offset/flags/size).
pub const DATA_SHRED_HEADER_BYTES: usize = 88;
/// Coding shred header total (common + counts/position).
pub const CODING_SHRED_HEADER_BYTES: usize = 89;
/// Exact chained-Merkle data shred length at Merkle height 6.
pub const DATA_SHRED_BYTES: usize = 1_203;
/// Exact chained-Merkle coding shred length at Merkle height 6.
pub const CODING_SHRED_BYTES: usize = 1_228;
/// One UDP datagram ceiling for gossip/repair/TVU messages.
pub const MAX_UDP_DATAGRAM_BYTES: usize = 1_232;
/// Retransmitter signature trailer length on resigned variants.
pub const RETRANSMITTER_TRAILER_BYTES: usize = 64;
/// Chained-Merkle root field length inside a shred.
pub const CHAINED_ROOT_BYTES: usize = 32;
/// Turbine retransmit fanout (`DATA_PLANE_FANOUT` in Agave
/// `solana-turbine` 4.2.2 `cluster_nodes.rs`, checked 2026-12-16).
/// A sourced constant for the indexing model only: the canonical
/// stake-weighted per-shred shuffle is still not reproduced.
pub const TURBINE_DATA_PLANE_FANOUT: usize = 200;
/// Minimum gossip PullRequest datagram: discriminant + CrdsFilter
/// (>= 37 bytes in the secondary protocol-spec encoding) + one
/// CrdsValue (>= 68). A floor only; payload grammar is not decoded.
pub const GOSSIP_PULL_REQUEST_MIN_BYTES: usize = 109;
/// Minimum gossip PushMessage/PullResponse datagram: discriminant
/// plus sender pubkey plus empty vec length (Agave `solana-gossip`
/// version 2.2.1 `protocol.rs`: empty push serializes to 44 bytes).
pub const GOSSIP_PUSH_PULL_MIN_BYTES: usize = 44;
/// Gossip PruneMessage length with zero pruned keys:
/// discriminant + outer pubkey + PruneData(pubkey, vec len,
/// signature, destination, wallclock); +32 per pruned key.
pub const GOSSIP_PRUNE_BASE_BYTES: usize = 180;
/// Exact gossip Ping/Pong datagram: discriminant + from[32] +
/// token[32] + signature[64].
pub const GOSSIP_PING_PONG_BYTES: usize = 132;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalShredKind {
    Data,
    Coding,
}

/// Structural rejection reasons. Each maps to a SIMD-0504 family-1
/// check (numbered in the variant docs) or an exact-length rule.
/// Signature validity (check 1) is deliberately separate:
/// [`verify_canonical_shred_leader_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalShredError {
    /// Datagram longer than the UDP ceiling or not the exact length
    /// its variant requires.
    WrongLength { expected: usize, got: usize },
    /// Variant byte is not chained/resigned at Merkle height 6
    /// (checks 6-7). Legacy/unchained variants are rejected, not
    /// approximated.
    UnsupportedVariant(u8),
    /// Check 2: `index >= MAX_SHREDS_PER_SLOT`.
    IndexTooLarge(u32),
    /// Checks 3-5: fec_set_index not a multiple of 32, or index
    /// outside `[fec_set_index, fec_set_index + 32)`.
    FecSetIndexMismatch { index: u32, fec_set_index: u32 },
    /// Caller-supplied cluster shred version does not match.
    ShredVersionMismatch { expected: u16, got: u16 },
    /// Check 8: last-in-slot flag without data-complete (`0x80`
    /// without `0x40`).
    InvalidDataFlags(u8),
    /// Check 9: data-complete set but index is not the FEC set's
    /// last data index.
    DataCompleteNotAtFecEnd(u32),
    /// Checks 10-11: parent_offset zero for a non-zero slot, nonzero
    /// for slot 0, or larger than the slot.
    InvalidParentOffset { slot: u64, parent_offset: u16 },
    /// Check 12: data `size` outside `[88, 88 + capacity]`.
    InvalidDataSize { size: u16, max: u16 },
    /// Checks 13-16: coding counts not 32/32, position >= 32, or
    /// position != index - fec_set_index.
    InvalidCodingHeader {
        num_data: u16,
        num_coding: u16,
        position: u16,
    },
    /// FEC-set consistency failure (family-2 subset).
    FecSetInconsistent(&'static str),
    /// The supplied header does not describe the supplied datagram
    /// (re-parsing the datagram yields a different header, or the
    /// datagram does not parse at all). Guards hand-crafted or
    /// mismatched `(header, datagram)` pairs from producing a
    /// silently wrong root or panicking on out-of-range slices.
    HeaderDatagramMismatch,
}

impl fmt::Display for CanonicalShredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CanonicalShredError {}

/// Parsed canonical-shaped shred header. Borrows nothing; payload
/// regions are exposed as byte ranges into the original datagram so
/// callers slice exactly what was validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalShredHeader {
    pub signature: [u8; 64],
    pub variant: u8,
    pub kind: CanonicalShredKind,
    /// Chained-resigned variant: final 64 bytes are a retransmitter
    /// signature trailer, excluded from leaf/erasure regions.
    pub resigned: bool,
    pub slot: u64,
    pub index: u32,
    pub shred_version: u16,
    pub fec_set_index: u32,
    /// Data shreds only.
    pub parent_offset: Option<u16>,
    /// Data shreds only: reference tick (low 6 bits) + completion
    /// bits `0x40` data-complete, `0xc0` last-in-slot.
    pub data_flags: Option<u8>,
    /// Data shreds only: end of header+ledger data (`size` field).
    pub data_size: Option<u16>,
    /// Coding shreds only.
    pub num_data_shreds: Option<u16>,
    pub num_coding_shreds: Option<u16>,
    pub coding_position: Option<u16>,
    pub datagram_len: usize,
}

impl CanonicalShredHeader {
    fn header_bytes(&self) -> usize {
        match self.kind {
            CanonicalShredKind::Data => DATA_SHRED_HEADER_BYTES,
            CanonicalShredKind::Coding => CODING_SHRED_HEADER_BYTES,
        }
    }

    fn trailer_bytes(&self) -> usize {
        if self.resigned {
            RETRANSMITTER_TRAILER_BYTES
        } else {
            0
        }
    }

    /// Ledger-data capacity (data) / erasure shard length (coding):
    /// total - header - chained root - proof - trailer. For data
    /// shreds the erasure shard additionally includes the 24 header
    /// bytes after the signature; see [`Self::erasure_shard_range`].
    pub fn payload_capacity(&self) -> usize {
        // Saturating: fields are public, so a hand-built header with a
        // tiny/zero `datagram_len` must yield 0, never underflow-panic
        // Parsed headers always take the exact path.
        self.datagram_len
            .saturating_sub(self.header_bytes())
            .saturating_sub(CHAINED_ROOT_BYTES)
            .saturating_sub(SHRED_PROOF_ENTRY_BYTES * SHRED_MERKLE_HEIGHT as usize)
            .saturating_sub(self.trailer_bytes())
    }

    /// Range of the chained-Merkle root field. Clamped inside
    /// `datagram_len` for hand-built headers (exact for parsed ones),
    /// so slicing a datagram of that length with it cannot panic.
    pub fn chained_root_range(&self) -> std::ops::Range<usize> {
        let start = (self.header_bytes() + self.payload_capacity()).min(self.datagram_len);
        let end = start
            .saturating_add(CHAINED_ROOT_BYTES)
            .min(self.datagram_len);
        start..end
    }

    /// Range of the 6 truncated Merkle proof entries (clamped as in
    /// [`Self::chained_root_range`]).
    pub fn proof_range(&self) -> std::ops::Range<usize> {
        let start = self.chained_root_range().end;
        let end = start
            .saturating_add(SHRED_PROOF_ENTRY_BYTES * SHRED_MERKLE_HEIGHT as usize)
            .min(self.datagram_len);
        start..end
    }

    /// Range of the retransmitter trailer, if resigned and the
    /// datagram is long enough to hold one.
    pub fn trailer_range(&self) -> Option<std::ops::Range<usize>> {
        (self.resigned && self.datagram_len >= RETRANSMITTER_TRAILER_BYTES)
            .then(|| self.datagram_len - RETRANSMITTER_TRAILER_BYTES..self.datagram_len)
    }

    /// Data shreds: exact ledger bytes `[88, size)`; bytes from
    /// `size` to the chained root are padding and never ledger data.
    /// `None` for a hand-built size outside `[88, datagram_len]`
    /// (parsed headers always carry a valid size).
    pub fn ledger_data_range(&self) -> Option<std::ops::Range<usize>> {
        self.data_size.and_then(|size| {
            let size = size as usize;
            (DATA_SHRED_HEADER_BYTES..=self.datagram_len)
                .contains(&size)
                .then_some(DATA_SHRED_HEADER_BYTES..size)
        })
    }

    /// Erasure shard region: data shreds protect the post-signature
    /// header too (`[64, chained_root)`); coding shreds carry parity
    /// over `[89, chained_root)`. Lengths match within a variant
    /// family (987 chained / 923 resigned).
    pub fn erasure_shard_range(&self) -> std::ops::Range<usize> {
        let start = match self.kind {
            CanonicalShredKind::Data => 64,
            CanonicalShredKind::Coding => CODING_SHRED_HEADER_BYTES,
        }
        .min(self.datagram_len);
        start..self.chained_root_range().start.max(start)
    }

    /// Leaf position in the 64-leaf FEC Merkle tree: data
    /// `index - fec_set_index`, coding `32 + position`.
    pub fn leaf_index(&self) -> u32 {
        // Saturating for hand-built headers (parsed: data leaf is
        // `index - fec_set_index` in 0..32, coding leaf in 32..64).
        match self.kind {
            CanonicalShredKind::Data => self.index.saturating_sub(self.fec_set_index),
            CanonicalShredKind::Coding => {
                (FEC_DATA_SHREDS as u32).saturating_add(self.coding_position.unwrap_or(0) as u32)
            }
        }
    }

    pub fn is_data_complete(&self) -> bool {
        self.data_flags.is_some_and(|f| f & 0x40 != 0)
    }

    pub fn is_last_in_slot(&self) -> bool {
        self.data_flags.is_some_and(|f| f & 0xc0 == 0xc0)
    }

    /// Parent slot implied by `parent_offset` (data shreds only).
    pub fn parent_slot(&self) -> Option<u64> {
        self.parent_offset
            .map(|offset| self.slot.saturating_sub(offset as u64))
    }
}

fn read_u16_le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}
fn read_u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}
fn read_u64_le(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// Parses and structurally validates one canonical-shaped shred
/// datagram (SIMD-0504 family-1 checks 2-16; check 1, the leader
/// signature, is [`verify_canonical_shred_leader_signature`]).
///
/// Only chained (`0x96` data / `0x66` coding) and chained-resigned
/// (`0xb6` / `0x76`) variants at Merkle height 6 with exact lengths
/// 1203/1228 are accepted. `expected_shred_version`, when supplied,
/// gates the cluster shred version. This is a structural subset:
/// passing it does not prove the shred came from the scheduled
/// leader, that its FEC set is a valid Reed-Solomon codeword, or
/// that Agave would accept it.
pub fn parse_canonical_shred(
    datagram: &[u8],
    expected_shred_version: Option<u16>,
) -> Result<CanonicalShredHeader, CanonicalShredError> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES || datagram.len() < CODING_SHRED_HEADER_BYTES {
        return Err(CanonicalShredError::WrongLength {
            expected: DATA_SHRED_BYTES,
            got: datagram.len(),
        });
    }
    let variant = datagram[64];
    let (kind, resigned, expected_len) = match variant {
        0x96 => (CanonicalShredKind::Data, false, DATA_SHRED_BYTES),
        0xb6 => (CanonicalShredKind::Data, true, DATA_SHRED_BYTES),
        0x66 => (CanonicalShredKind::Coding, false, CODING_SHRED_BYTES),
        0x76 => (CanonicalShredKind::Coding, true, CODING_SHRED_BYTES),
        other => return Err(CanonicalShredError::UnsupportedVariant(other)),
    };
    if datagram.len() != expected_len {
        return Err(CanonicalShredError::WrongLength {
            expected: expected_len,
            got: datagram.len(),
        });
    }
    let slot = read_u64_le(datagram, 65);
    let index = read_u32_le(datagram, 73);
    let shred_version = read_u16_le(datagram, 77);
    let fec_set_index = read_u32_le(datagram, 79);
    if let Some(expected) = expected_shred_version
        && shred_version != expected
    {
        return Err(CanonicalShredError::ShredVersionMismatch {
            expected,
            got: shred_version,
        });
    }
    if index >= MAX_SHREDS_PER_SLOT {
        return Err(CanonicalShredError::IndexTooLarge(index));
    }
    // Order matters: the fec_set_index cap is checked before the
    // range test so `fec_set_index + 32` can never overflow on an
    // adversarial header (e.g. fec_set_index near u32::MAX).
    if !fec_set_index.is_multiple_of(FEC_DATA_SHREDS as u32)
        || fec_set_index > MAX_SHREDS_PER_SLOT - FEC_DATA_SHREDS as u32
        || index < fec_set_index
        || index >= fec_set_index + FEC_DATA_SHREDS as u32
    {
        return Err(CanonicalShredError::FecSetIndexMismatch {
            index,
            fec_set_index,
        });
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&datagram[..64]);
    let mut header = CanonicalShredHeader {
        signature,
        variant,
        kind,
        resigned,
        slot,
        index,
        shred_version,
        fec_set_index,
        parent_offset: None,
        data_flags: None,
        data_size: None,
        num_data_shreds: None,
        num_coding_shreds: None,
        coding_position: None,
        datagram_len: datagram.len(),
    };
    match kind {
        CanonicalShredKind::Data => {
            let parent_offset = read_u16_le(datagram, 83);
            let flags = datagram[85];
            let size = read_u16_le(datagram, 86);
            if flags & 0xc0 == 0x80 {
                return Err(CanonicalShredError::InvalidDataFlags(flags));
            }
            if flags & 0x40 != 0 && index % FEC_DATA_SHREDS as u32 != 31 {
                return Err(CanonicalShredError::DataCompleteNotAtFecEnd(index));
            }
            let parent_ok = if slot == 0 {
                parent_offset == 0
            } else {
                parent_offset != 0 && parent_offset as u64 <= slot
            };
            if !parent_ok {
                return Err(CanonicalShredError::InvalidParentOffset {
                    slot,
                    parent_offset,
                });
            }
            let max_size = (DATA_SHRED_HEADER_BYTES + header.payload_capacity()) as u16;
            if size < DATA_SHRED_HEADER_BYTES as u16 || size > max_size {
                return Err(CanonicalShredError::InvalidDataSize {
                    size,
                    max: max_size,
                });
            }
            header.parent_offset = Some(parent_offset);
            header.data_flags = Some(flags);
            header.data_size = Some(size);
        }
        CanonicalShredKind::Coding => {
            let num_data = read_u16_le(datagram, 83);
            let num_coding = read_u16_le(datagram, 85);
            let position = read_u16_le(datagram, 87);
            if num_data != FEC_DATA_SHREDS
                || num_coding != FEC_CODING_SHREDS
                || position >= FEC_CODING_SHREDS
                || position as u32 != index - fec_set_index
            {
                return Err(CanonicalShredError::InvalidCodingHeader {
                    num_data,
                    num_coding,
                    position,
                });
            }
            header.num_data_shreds = Some(num_data);
            header.num_coding_shreds = Some(num_coding);
            header.coding_position = Some(position);
        }
    }
    Ok(header)
}

/// Reconstructs the FEC Merkle root from one shred: leaf =
/// SHA256(`0x00 || "SOLANA_MERKLE_SHREDS_LEAF" || datagram[64:proof]`),
/// node = SHA256(`0x01 || "SOLANA_MERKLE_SHREDS_NODE" || left[0:20] ||
/// right[0:20]`), folding the six 20-byte proof entries by leaf-index
/// bits. Domain strings/layout are from secondary protocol-spec
/// sources (see docs); differential proof against pinned Agave is
/// still required before trusting this against real shreds.
pub fn canonical_shred_merkle_root(
    header: &CanonicalShredHeader,
    datagram: &[u8],
) -> Result<[u8; 32], CanonicalShredError> {
    if datagram.len() != header.datagram_len {
        return Err(CanonicalShredError::WrongLength {
            expected: header.datagram_len,
            got: datagram.len(),
        });
    }
    // The header must be exactly what parsing this datagram
    // produces. Without this, a header from another shred (same
    // length, different variant family) or a hand-crafted header
    // would fold the proof at wrong offsets, or panic slicing.
    if parse_canonical_shred(datagram, None).as_ref() != Ok(header) {
        return Err(CanonicalShredError::HeaderDatagramMismatch);
    }
    let proof = header.proof_range();
    let mut leaf_input = Vec::with_capacity(26 + proof.start - 64);
    leaf_input.push(0x00);
    leaf_input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
    leaf_input.extend_from_slice(&datagram[64..proof.start]);
    let mut node = crate::hash::sha256(&leaf_input);
    let mut leaf_index = header.leaf_index();
    for entry in datagram[proof].as_chunks::<SHRED_PROOF_ENTRY_BYTES>().0 {
        let mut sibling = [0u8; 20];
        sibling.copy_from_slice(entry);
        let (left, right) = if leaf_index.is_multiple_of(2) {
            (&node[..20], &sibling[..])
        } else {
            (&sibling[..], &node[..20])
        };
        let mut node_input = Vec::with_capacity(26 + 40);
        node_input.push(0x01);
        node_input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_NODE");
        node_input.extend_from_slice(left);
        node_input.extend_from_slice(right);
        node = crate::hash::sha256(&node_input);
        leaf_index /= 2;
    }
    Ok(node)
}

/// SIMD-0504 check 1 as a separate step: the common-header signature
/// must verify under the *scheduled leader's* key over the raw
/// 32-byte reconstructed Merkle root. The caller supplies the leader
/// key (e.g. from `consensus_model::LeaderSchedule::leader_at`);
/// this function cannot know whether that schedule is canonical.
pub fn verify_canonical_shred_leader_signature(
    header: &CanonicalShredHeader,
    merkle_root: &[u8; 32],
    scheduled_leader: &[u8; 32],
) -> bool {
    crate::auth::verify_signature(scheduled_leader, &header.signature, merkle_root)
}

/// FEC-set consistency subset (SIMD-0504 family 2): every shred must
/// agree on variant family (all chained or all chained-resigned —
/// family-2 check 2, "same shred type", read this way because data
/// and coding shreds must coexist in one 64-leaf set, while mixed
/// chained/resigned members have different erasure shard lengths,
/// 987 vs 923, and cannot share one Reed-Solomon codeword), slot,
/// shred version, fec_set_index, chained root, and reconstructed
/// Merkle root; leaf positions must be unique; data shreds must
/// agree on parent_offset; and the size/padding rule holds (after
/// the first non-maximum-size data shred, later data shreds are
/// minimum-size and the set's final data shred is data-complete).
/// Different leader signatures over the same root are accepted, per
/// SIMD-0504's note; signature validity is per-shred, separate.
///
/// Scope, exactly: this checks consistency of the shreds *given*.
/// A partial subset passing is not proof of a complete 32+32 set
/// (SIMD-0317 completeness is the caller's count check). Not
/// checked, honestly: Reed-Solomon codeword validity and
/// chained-root linkage to the previous set. Input is
/// `(header, datagram)` pairs; each pair is re-validated against
/// its datagram before any slicing.
pub fn validate_canonical_fec_set(
    shreds: &[(&CanonicalShredHeader, &[u8])],
) -> Result<[u8; 32], CanonicalShredError> {
    let Some((first, first_bytes)) = shreds.first() else {
        return Err(CanonicalShredError::FecSetInconsistent("empty FEC set"));
    };
    if shreds.len() > (FEC_DATA_SHREDS + FEC_CODING_SHREDS) as usize {
        return Err(CanonicalShredError::FecSetInconsistent(
            "more shreds than 32+32",
        ));
    }
    // Re-validates the first pair before slicing its chained root.
    let root = canonical_shred_merkle_root(first, first_bytes)?;
    let chained = &first_bytes[first.chained_root_range()];
    let mut leaves = BTreeSet::new();
    let mut parent_offset: Option<u16> = None;
    let mut data_by_index: Vec<&CanonicalShredHeader> = Vec::new();
    for (header, bytes) in shreds {
        if header.resigned != first.resigned {
            return Err(CanonicalShredError::FecSetInconsistent(
                "variant family disagreement",
            ));
        }
        if header.slot != first.slot
            || header.shred_version != first.shred_version
            || header.fec_set_index != first.fec_set_index
        {
            return Err(CanonicalShredError::FecSetInconsistent(
                "slot/version/fec_set_index disagreement",
            ));
        }
        // Root reconstruction first: it re-validates the
        // (header, datagram) pair, so the chained-root slice below
        // is always in range.
        if canonical_shred_merkle_root(header, bytes)? != root
            || &bytes[header.chained_root_range()] != chained
        {
            return Err(CanonicalShredError::FecSetInconsistent(
                "chained-root or Merkle-root disagreement",
            ));
        }
        if !leaves.insert(header.leaf_index()) {
            return Err(CanonicalShredError::FecSetInconsistent(
                "duplicate leaf position",
            ));
        }
        if header.kind == CanonicalShredKind::Data {
            match parent_offset {
                None => parent_offset = header.parent_offset,
                Some(p) if p != header.parent_offset.unwrap_or(0) => {
                    return Err(CanonicalShredError::FecSetInconsistent(
                        "parent_offset disagreement",
                    ));
                }
                _ => {}
            }
            data_by_index.push(header);
        }
    }
    data_by_index.sort_by_key(|h| h.index);
    let mut padding_started = false;
    for header in &data_by_index {
        let max_size = (DATA_SHRED_HEADER_BYTES + header.payload_capacity()) as u16;
        let size = header.data_size.unwrap_or(0);
        if padding_started && size != DATA_SHRED_HEADER_BYTES as u16 {
            return Err(CanonicalShredError::FecSetInconsistent(
                "non-minimum data shred after padding started",
            ));
        }
        if size < max_size {
            padding_started = true;
        }
    }
    if padding_started
        && let Some(last) = data_by_index.last()
        && last.index == first.fec_set_index + 31
        && !last.is_data_complete()
    {
        return Err(CanonicalShredError::FecSetInconsistent(
            "padded FEC set final data shred not data-complete",
        ));
    }
    Ok(root)
}

/// Gossip message kinds by `u32` little-endian discriminant.
/// Classification only: payload grammar (CRDS values, filters,
/// contact info) is not decoded here and must not be trusted from
/// this label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipMessageKind {
    PullRequest,
    PullResponse,
    PushMessage,
    PruneMessage,
    PingMessage,
    PongMessage,
}

/// Classifies one gossip datagram's framing: at most
/// [`MAX_UDP_DATAGRAM_BYTES`], discriminant (`u32` LE, Agave
/// `solana-gossip` 2.2.1 `Protocol` enum order) in `0..=5`, and the
/// exact/minimum bincode framing length for the kind:
///
/// - PullRequest: at least [`GOSSIP_PULL_REQUEST_MIN_BYTES`]
///   (discriminant + CrdsFilter + one CrdsValue floor).
/// - PullResponse/PushMessage: at least
///   [`GOSSIP_PUSH_PULL_MIN_BYTES`], and the `Vec<CrdsValue>` count
///   at offset 36 must fit (each value is at least 68 bytes:
///   signature + discriminant).
/// - PruneMessage: exactly [`GOSSIP_PRUNE_BASE_BYTES`] + 32 per
///   pruned key (count at offset 68).
/// - Ping/Pong: exactly [`GOSSIP_PING_PONG_BYTES`].
///
/// Framing only: payload contents (CRDS values, filters, contact
/// info, signatures) are returned unexamined, and a kind label is
/// never evidence the payload is valid.
pub fn classify_gossip_datagram(datagram: &[u8]) -> Result<GossipMessageKind, CanonicalShredError> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES || datagram.len() < 4 {
        return Err(CanonicalShredError::WrongLength {
            expected: MAX_UDP_DATAGRAM_BYTES,
            got: datagram.len(),
        });
    }
    let kind = match read_u32_le(datagram, 0) {
        0 => GossipMessageKind::PullRequest,
        1 => GossipMessageKind::PullResponse,
        2 => GossipMessageKind::PushMessage,
        3 => GossipMessageKind::PruneMessage,
        4 => GossipMessageKind::PingMessage,
        5 => GossipMessageKind::PongMessage,
        other => {
            return Err(CanonicalShredError::UnsupportedVariant(
                u8::try_from(other).unwrap_or(u8::MAX),
            ));
        }
    };
    let wrong_len = |expected: usize| CanonicalShredError::WrongLength {
        expected,
        got: datagram.len(),
    };
    match kind {
        GossipMessageKind::PullRequest => {
            if datagram.len() < GOSSIP_PULL_REQUEST_MIN_BYTES {
                return Err(wrong_len(GOSSIP_PULL_REQUEST_MIN_BYTES));
            }
        }
        GossipMessageKind::PullResponse | GossipMessageKind::PushMessage => {
            if datagram.len() < GOSSIP_PUSH_PULL_MIN_BYTES {
                return Err(wrong_len(GOSSIP_PUSH_PULL_MIN_BYTES));
            }
            let count = read_u64_le(datagram, 36);
            let min_len = count
                .checked_mul(68)
                .and_then(|values| values.checked_add(GOSSIP_PUSH_PULL_MIN_BYTES as u64));
            if min_len.is_none_or(|min| (datagram.len() as u64) < min) {
                return Err(wrong_len(
                    min_len
                        .and_then(|min| usize::try_from(min).ok())
                        .unwrap_or(usize::MAX),
                ));
            }
        }
        GossipMessageKind::PruneMessage => {
            if datagram.len() < GOSSIP_PRUNE_BASE_BYTES {
                return Err(wrong_len(GOSSIP_PRUNE_BASE_BYTES));
            }
            let count = read_u64_le(datagram, 68);
            let expected = count
                .checked_mul(32)
                .and_then(|keys| keys.checked_add(GOSSIP_PRUNE_BASE_BYTES as u64));
            if expected != Some(datagram.len() as u64) {
                return Err(wrong_len(
                    expected
                        .and_then(|len| usize::try_from(len).ok())
                        .unwrap_or(usize::MAX),
                ));
            }
        }
        GossipMessageKind::PingMessage | GossipMessageKind::PongMessage => {
            if datagram.len() != GOSSIP_PING_PONG_BYTES {
                return Err(wrong_len(GOSSIP_PING_PONG_BYTES));
            }
        }
    }
    Ok(kind)
}

/// Turbine layer sizes for `peer_count` ordered peers and a fanout:
/// layer 0 is the single root, layer 1 is `fanout` peers, each next
/// layer grows by `fanout` until peers run out (Agave
/// `cluster_nodes.rs` layout: root `[0]`, layer 1 `[1..=fanout]`,
/// layer 2 neighborhoods of `fanout`). `peer_count` excludes the
/// leader, whom canonical Turbine removes from the tree. The peer
/// *ordering* (stake-weighted per-shred shuffle seeded by
/// leader/slot/index/type) and the neighbor `tvu_forwards` path are
/// canonical behaviour this arithmetic does not reproduce. Pass
/// [`TURBINE_DATA_PLANE_FANOUT`] for the sourced cluster fanout.
pub fn turbine_layer_sizes(peer_count: usize, fanout: usize) -> Vec<usize> {
    if peer_count == 0 || fanout == 0 {
        return Vec::new();
    }
    let mut layers = Vec::new();
    let mut remaining = peer_count;
    let mut layer_capacity = 1usize;
    while remaining > 0 {
        let size = layer_capacity.min(remaining);
        layers.push(size);
        remaining -= size;
        layer_capacity = layer_capacity.saturating_mul(fanout);
    }
    layers
}

/// Downstream retransmit indices for the peer at `index` in an
/// ordered Turbine tree: children occupy the contiguous block of the
/// next layer assigned to this peer's position within its layer.
/// Returns empty for the last layer / out-of-range index. Pure
/// indexing model over a caller-supplied ordering; see
/// [`turbine_layer_sizes`] for what is not modelled.
pub fn turbine_children(peer_count: usize, fanout: usize, index: usize) -> Vec<usize> {
    let layers = turbine_layer_sizes(peer_count, fanout);
    let mut layer_start = 0usize;
    for (depth, &size) in layers.iter().enumerate() {
        if index < layer_start + size {
            let Some(&next_size) = layers.get(depth + 1) else {
                return Vec::new();
            };
            let position_in_layer = index - layer_start;
            let next_start = layer_start + size;
            // Saturating: huge pure-number peer_count/fanout inputs
            // must not overflow-panic. A saturated
            // child_start is past the next layer, yielding empty,
            // which is the correct block for such positions. Note
            // the returned Vec is inherently O(children); callers
            // must cap fanout/peer_count from untrusted input.
            let child_start = next_start.saturating_add(position_in_layer.saturating_mul(fanout));
            let child_end = child_start
                .saturating_add(fanout)
                .min(next_start.saturating_add(next_size));
            if child_start >= child_end {
                return Vec::new();
            }
            return (child_start..child_end).collect();
        }
        layer_start += size;
    }
    Vec::new()
}

// ---------------------------------------------------------------------
// Accept / malformed flood gate (loopback simulation runtime)
//
// The listener previously bounded only *simultaneous* connections:
// a flood of short-lived malformed connections could churn reader
// threads at unbounded rate while never holding many slots at once.
// This gate bounds accepts per window and, after a malformed-frame
// budget inside a window is exhausted, refuses new connections for
// a cooldown window. It is deterministic over a caller-supplied
// logical millisecond clock (clamped monotonic) so flood behaviour
// is testable without sleeps. Scope, exactly: loopback simulation
// hardening only -- no authentication, no per-IP fairness (every
// loopback peer shares an IP), and no canonical-networking claim.
// ---------------------------------------------------------------------

/// Deterministic accept/malformed flood gate; see section docs.
#[derive(Debug, Clone)]
pub struct AcceptFloodGate {
    window_ms: u64,
    max_accepts: usize,
    max_malformed: usize,
    window_start_ms: Option<u64>,
    accepts_in_window: usize,
    malformed_in_window: usize,
    cooldown_until_ms: u64,
    last_now_ms: u64,
    rejected_accepts: u64,
}

impl AcceptFloodGate {
    pub fn new(window: Duration, max_accepts: usize, max_malformed: usize) -> Self {
        Self {
            window_ms: (window.as_millis() as u64).max(1),
            max_accepts: max_accepts.max(1),
            max_malformed,
            window_start_ms: None,
            accepts_in_window: 0,
            malformed_in_window: 0,
            cooldown_until_ms: 0,
            last_now_ms: 0,
            rejected_accepts: 0,
        }
    }

    fn roll(&mut self, now_ms: u64) -> u64 {
        let now_ms = self.last_now_ms.max(now_ms);
        self.last_now_ms = now_ms;
        match self.window_start_ms {
            None => self.window_start_ms = Some(now_ms),
            Some(start) if now_ms >= start.saturating_add(self.window_ms) => {
                self.window_start_ms = Some(now_ms);
                self.accepts_in_window = 0;
                self.malformed_in_window = 0;
            }
            Some(_) => {}
        }
        now_ms
    }

    /// Whether one new connection may be accepted at `now_ms`.
    /// A refused accept consumes no budget beyond the rejection
    /// counter, and the caller must close the socket without
    /// spawning a reader thread or writing a reply.
    pub fn try_accept(&mut self, now_ms: u64) -> bool {
        let now_ms = self.roll(now_ms);
        if now_ms < self.cooldown_until_ms || self.accepts_in_window >= self.max_accepts {
            self.rejected_accepts = self.rejected_accepts.saturating_add(1);
            return false;
        }
        self.accepts_in_window += 1;
        true
    }

    /// Records one malformed/oversized frame at `now_ms`. Reaching
    /// the budget starts a cooldown of one window from now, during
    /// which [`Self::try_accept`] refuses every new connection;
    /// already-connected peers are unaffected. `max_malformed == 0`
    /// disables the cooldown.
    pub fn record_malformed(&mut self, now_ms: u64) {
        let now_ms = self.roll(now_ms);
        self.malformed_in_window = self.malformed_in_window.saturating_add(1);
        if self.max_malformed > 0 && self.malformed_in_window >= self.max_malformed {
            self.cooldown_until_ms = self
                .cooldown_until_ms
                .max(now_ms.saturating_add(self.window_ms));
        }
    }

    pub fn rejected_accepts(&self) -> u64 {
        self.rejected_accepts
    }

    pub fn in_cooldown(&mut self, now_ms: u64) -> bool {
        let now_ms = self.roll(now_ms);
        now_ms < self.cooldown_until_ms
    }
}
