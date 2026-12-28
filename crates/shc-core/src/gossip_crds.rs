//! Canonical gossip/CRDS remainder: the variants, filter, prune,
//! and merge rules that `canonical_net` deliberately left open.
//!
//! In simple words: validators gossip an address book (CRDS).
//! Each entry is signed by its owner and carries a wallclock.
//! `canonical_net` already reads some entry kinds. This module
//! reads the remaining kinds whose byte shape is pinned by
//! published source text, reads the "what am I missing?" filter
//! in a pull request, models "stop sending me entries about X"
//! prune messages, and models the table rule that decides which
//! of two entries for the same slot in the book wins. It also
//! adds local anti-poisoning bounds: per-peer quotas and
//! stale/future wallclock rejection. Those bounds are receiver
//! policy, not protocol law, and are labelled as such wherever
//! they appear.
//!
//! # Provenance, exactly (checked 2026-12-16)
//!
//! Every layout below is derived from published Agave crate
//! source text on docs.rs, not from a running client. No peer
//! was contacted. Passing these parsers proves agreement with
//! the cited source text on the tested vectors only; it does
//! not prove compatibility with a running reference client.
//!
//! Validator-ready remainder: shred-version gating
//! on values that carry one, a normalized contact-info view and
//! fresh/gated peer query over the table, PushMessage /
//! PullResponse batch framing + atomic-framing batch admission
//! (in-batch identity-hash dedup, per-batch distinct-owner cap),
//! pull-response and push selection from the table under byte
//! budgets (filter partition/Bloom, prune suppression incl. the
//! NodeInstance force-push exception, freshness, shred-version
//! owner filtering), a bounded push dedup tracker, and a
//! distinct-owner table cap. Selection order is deterministic
//! (identity-hash order) where canonical iteration order is
//! hash-table order; that difference is labelled local policy.
//! Live-compat handshake simulation: pull-filter
//! construction/encoding, PullRequest encoding, contact-info
//! compatibility verdicts, and a bounded two-node pull/push
//! contact-info exchange over exact signed bytes through the
//! parse/verify/admit/select/encode paths above — in-memory
//! only, no socket, no peer, no keys, transport identity
//! caller-asserted ([`HANDSHAKE_SIM_LABEL`]).
//! Hardening: bounded equivocation evidence
//! (two signature-valid values for one label with the same
//! original merge tuple but different identity hashes are
//! recorded, order-independently, instead of the loser being
//! silently forgotten), failed/displaced-hash replay dedup
//! (a retained losing hash replays as `Outdated` under peer
//! quota without re-verifying Ed25519 or evicting other
//! retained hashes), a multi-entry prune replay cache with a
//! per-peer prune verification rate cap (alternating prunes
//! cannot force unbounded re-verification), and a feasible
//! localhost live-proof harness
//! ([`run_localhost_gossip_proof`]): real UDP datagrams over
//! 127.0.0.1 ephemeral ports through the same parse/verify/
//! admit/select/encode paths. Localhost proof is exactly
//! that; it is not devnet, not a reference client, and proves
//! no stake/active-set/ping-pong behaviour.
//! Hardening: equivocation evidence now
//! retains both exact signed value encodings under a global
//! byte budget plus a per-owner record cap, so a record is
//! independently re-verifiable ([`verify_equivocation_evidence`])
//! instead of two unattributable hashes, and one owner cannot
//! fill the whole evidence store; evidence is recorded after
//! signature/freshness checks but before shred-gate/peer-quota
//! rejection, so quota exhaustion cannot hide a signed
//! conflict. Prune verification quota is charged to the
//! transport peer ([`PruneState::apply_from`]), never the
//! claimed prune pubkey a forger can spoof to burn a victim's
//! budget; the legacy no-transport entry charges one shared
//! bucket. [`run_localhost_gossip_proof_with_prunes`] also
//! delivers pre-signed prune datagrams over the same real
//! loopback UDP sockets before the pull/push rounds.
//! (local model only): stale entries are
//! evicted before every table-cap rejection (entry, byte,
//! distinct-owner, per-owner, replacement byte cap) instead
//! of only entry/byte caps, so a stale Sybil owner set no
//! longer blocks fresh owners until a manual purge — fresh
//! entries are still never evicted, so a fresh first-come
//! Sybil set still fills the caps and no eclipse resistance
//! is claimed. Contact-info decisions are unified: among
//! fresh views modern is preferred over legacy and only
//! then are shred gate/socket applied, identically in
//! `contact_infos`, `peer_eligible`, and selection owner
//! versions (previously a legacy entry could evade a fresh
//! modern shred mismatch in one path while a stale modern
//! entry vetoed a fresh legacy entry in another), and
//! legacy gossip sockets now use the same public-only
//! policy as modern ones. Differential-style tests live in
//! `tests/cr14_gossip.rs` (order-independence/convergence,
//! push-vs-pull prune asymmetry, gate matrix, cap/stale
//! eviction). All of this is in-memory model proof;
//! live proof still needs a host with non-loopback UDP
//! egress (blocked in this VM) plus a reference client —
//! see `gossip_ping_pong::LIVE_GOSSIP_UDP_BLOCKER`.
//! (local model only): stake-weighted
//! active-set peer selection over the fresh, shred-gated,
//! socket-bearing contact infos ([`CrdsTableModel::select_stake_weighted_peers`]):
//! sampling without replacement with probability proportional
//! to caller-supplied epoch stake (canonical `WeightedShuffle`
//! distribution; zero-stake identities last and excluded by
//! default), ping-verified gating, equivocating owners
//! excluded, and a per-subnet cap so one network block cannot
//! fill the set. This bounds Sybil/eclipse influence to
//! stake share plus the subnet cap; it is not a replica of
//! Agave's stake-bucketed push active set and proves nothing
//! live — see [`LIVE_GOSSIP_PEER_SELECTION_SEAM`].
//! (local model only): product-of-caps
//! bounds are closed where they dwarfed the table itself —
//! total peer-window owner entries across all transport
//! peers are globally capped (per-peer distinct-owner cap x
//! peer-window cap previously multiplied to millions of
//! retained owners), prune verify-window expiry no longer
//! rescans every window for each new Sybil transport
//! identity, stake selection draws lazily instead of
//! ordering every candidate and its subnet key normalizes
//! IPv4-mapped IPv6 to the embedded IPv4 /24 (mapped and
//! native forms of one block previously got separate subnet
//! allowances), admission caches each entry's shred version
//! and contact-info view so pull/push selection and peer
//! queries never reparse stored values under requester
//! pressure, pull selection validates filter/caller
//! freshness/timeout up front (even on an empty table),
//! batch distinct-owner accounting counts duplicate/outdated
//! owners (only rejected values stay free), filter grammar
//! requires exactly the blocks its bit length implies and
//! filter encoding is fallible/fail-closed for directly
//! constructed filters, zero sender identities are
//! refused where this module produces messages,
//! and contact-info compatibility refuses zero identities
//! and unusable/private gossip sockets in directly
//! constructed views. All local model; UDP to a real peer
//! remains blocked and unproven.
//! Still missing vs canonical, exactly: entrypoint
//! discovery, transport, Vote payload grammar, Flate2
//! inflation, stake-bucketed push active set, and
//! differential proof vs a running client. Table caps alone
//! still give no eclipse resistance: a first-come Sybil set
//! can fill bounded table slots; selection is where stake
//! weighting now applies.
//!
//! * Variant order, index bounds, deprecated set, merge comment
//!   ("latest wallclock is picked"), `Vote`/`LegacyVersion`/
//!   `Version` wrapper fields, `NodeInstance::overrides`:
//!   `solana-gossip` 2.2.1 `crds_data.rs`
//!   <https://docs.rs/crate/solana-gossip/2.2.1/source/src/crds_data.rs>
//! * `LegacyVersion1` / `LegacyVersion2` field order:
//!   `solana-version` 3.1.1 `legacy.rs`
//!   <https://docs.rs/solana-version/3.1.1/src/solana_version/legacy.rs.html>
//! * `DuplicateShred` fields, header size 63, index bound 512,
//!   chunk sanitize: `solana-gossip` 2.1.1 `duplicate_shred.rs`
//!   <https://docs.rs/crate/solana-gossip/2.1.1/source/src/duplicate_shred.rs>
//!   `ShredType` wire bytes Data=165, Code=90:
//!   <https://docs.rs/solana-ledger/2.1.14/solana_ledger/shred/enum.ShredType.html>
//! * Restart values, `SlotsOffsets` order (RLE=0, raw=1),
//!   varint `u16` runs alternating selected/unselected starting
//!   selected, `MAX_BYTES=824`, `MAX_SLOTS=65535`, sanitize =
//!   wallclock + hash only: `solana-gossip` 2.1.14
//!   `restart_crds_values.rs`
//!   <https://docs.rs/solana-gossip/2.1.14/src/solana_gossip/restart_crds_values.rs.html>
//! * Protocol order (PullRequest=0, PullResponse=1,
//!   PushMessage=2, PruneMessage=3, Ping=4, Pong=5),
//!   `PruneData` field order, both prune signable forms,
//!   `MAX_CRDS_OBJECT_SIZE=928`, push/pull payload cap 1188,
//!   `MAX_PRUNE_DATA_NODES=32`, prune prefix:
//!   `solana-gossip` 2.2.1 `protocol.rs`
//!   <https://docs.rs/crate/solana-gossip/2.2.1/source/src/protocol.rs>
//! * Identity hash `SHA256(signature || bincode CrdsData)`,
//!   label set and label order: `solana-gossip` 3.0.8
//!   `crds_value.rs`
//!   <https://docs.rs/solana-gossip/3.0.8/src/solana_gossip/crds_value.rs.html>
//! * Merge/override: ContactInfo outset special case plus
//!   wallclock, then larger identity hash wins:
//!   `solana-gossip` 3.1.1 `crds.rs`
//!   <https://docs.rs/solana-gossip/3.1.1/src/solana_gossip/crds.rs.html>
//!   The 2.2.7 `crds.rs` additionally special-cases
//!   NodeInstance; 3.1.1 does not. Both profiles are modelled
//!   ([`MergeProfile`]) instead of silently picking one.
//!   <https://docs.rs/solana-gossip/2.2.7/src/solana_gossip/crds.rs.html>
//! * Pull filter field order `CrdsFilter { filter, mask,
//!   mask_bits }`, mask partition test, caller wallclock
//!   window, 15 s pull timeout, 20 s failed-insert retention:
//!   `solana-gossip` 3.0.2 `crds_gossip_pull.rs`
//!   <https://docs.rs/solana-gossip/3.0.2/src/solana_gossip/crds_gossip_pull.rs.html>
//! * Prune timeout 500 ms and destination/expiry semantics:
//!   `solana-gossip` 2.1.11 `crds_gossip.rs` / 2.3.12
//!   `crds_gossip_push.rs` (source snippets; the 500 ms value
//!   is stable across the versions checked).
//! * Bloom/BitVec byte grammar (option tag + block count +
//!   blocks + bit length; FNV-1a seeded positions) and
//!   `CompressedSlots` order (Flate2=0, Uncompressed=1) are
//!   corroborated by a secondary protocol specification,
//!   <https://bw-solana.github.io/solana-protocol-spec/06-validator-wire-protocols.html>
//!   used only for field-sequence corroboration. That spec's
//!   newer-epoch processing claims (deprecated variants
//!   discarded, Vote/EpochSlots/DuplicateShred discarded
//!   before signature check) are **not** adopted: they conflict
//!   with the pinned 2.2.1-era grammar this tree decodes.
//!   The `bv` crate invariant `bit_len <= blocks * block_bits`
//!   is enforced; the exact `bv` serde byte grammar was not
//!   pinned from primary `bv` source, so the
//!   BitVec encoding remains secondary-corroborated.
//!
//! # What is decoded, what is rejected, and why
//!
//! Decoded here: EpochSlots (5), LegacyVersion (6), Version
//! (7), DuplicateShred (9), RestartLastVotedForkSlots (12),
//! RestartHeaviestFork (13). Delegated to `canonical_net`:
//! 0, 2, 3, 4, 8, 10, 11. Explicitly rejected: Vote (1). Its
//! index bound and owner offset are pinned, but the payload
//! embeds a full transaction that must parse as a vote
//! instruction; that grammar is not pinned in this tree, so
//! the length is never guessed. Flate2-compressed EpochSlots
//! entries are framed and preserved raw but never inflated
//! (no flate dependency in this tree; inflation is also a
//! decompression-bomb surface). Slot expansion for those
//! entries returns an explicit error.
//!
//! # What this is not
//!
//! No socket, no peer, no cluster, no mainnet, no custom
//! crypto. Signature checks reuse `crate::auth`; the identity
//! hash reuses the in-tree SHA-256; the Bloom FNV-1a position
//! hash is a non-cryptographic membership hash, implemented
//! exactly as the pinned source describes. Quotas and
//! stale/future windows bound local work and memory; they do
//! not prove eclipse resistance, which also needs peer
//! selection, stake weighting, and an active set — all still
//! must-prove. The proven / feasible-now / must-prove list
//! lives in `docs/ARCHITECTURE.md`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;

use crate::canonical_net::{
    CRDS_MAX_EPOCH_SLOTS, CRDS_MAX_VOTES, CRDS_MAX_WALLCLOCK, CanonicalNetError, CrdsDataSubset,
    is_public_ip, parse_crds_value_prefix,
};
use crate::net_runtime::MAX_UDP_DATAGRAM_BYTES;

/// Label for every result from this module.
pub const GOSSIP_CRDS_LABEL: &str = "canonical-shaped gossip/CRDS remainder model only: \
    layouts per cited Agave crate source text, not proven against a running reference client, \
    no peer contacted";

/// `MAX_CRDS_OBJECT_SIZE` (protocol.rs): the serialized-size
/// target for one CRDS object. Documented, not enforced as a
/// parse cap; the table's value-size policy defaults to the
/// larger push/pull payload cap below.
pub const MAX_CRDS_OBJECT_SIZE: usize = 928;
/// Push/pull payload cap: `PACKET_DATA_SIZE - 44`.
pub const PUSH_PULL_MAX_PAYLOAD_BYTES: usize = 1_188;
/// DuplicateShred payload cap: `PACKET_DATA_SIZE - 115`.
pub const DUPLICATE_SHRED_MAX_PAYLOAD_BYTES: usize = 1_117;
/// DuplicateShred index bound (`MAX_DUPLICATE_SHREDS`).
pub const CRDS_MAX_DUPLICATE_SHREDS: u16 = 512;
/// EpochSlots per-entry slot bound (`MAX_SLOTS_PER_ENTRY`);
/// `num` must be strictly below this.
pub const MAX_SLOTS_PER_ENTRY: u64 = 2_048 * 8;
/// Prune origin cap on the wire (`MAX_PRUNE_DATA_NODES`).
pub const MAX_PRUNE_DATA_NODES: usize = 32;
/// Prune signable-data prefix for the prefixed form.
pub const PRUNE_DATA_PREFIX: &[u8] = b"\xffSOLANA_PRUNE_DATA";
/// Prune freshness timeout (`CRDS_GOSSIP_PRUNE_MSG_TIMEOUT_MS`).
pub const PRUNE_TIMEOUT_MS: u64 = 500;
/// Pull CRDS timeout (`CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS`).
pub const PULL_CRDS_TIMEOUT_MS: u64 = 15_000;
/// Failed-insert hash retention (`FAILED_INSERTS_RETENTION_MS`).
pub const FAILED_INSERTS_RETENTION_MS: u64 = 20_000;
/// Restart offsets byte budget (`RestartLastVotedForkSlots::MAX_BYTES`).
pub const RESTART_OFFSETS_MAX_BYTES: usize = 824;
/// Restart slot cap (`RestartLastVotedForkSlots::MAX_SLOTS`).
pub const RESTART_MAX_SLOTS: usize = u16::MAX as usize;
/// Labels one owner can occupy: 32 vote + 255 epoch-slots +
/// 512 duplicate-shred indexed labels + 11 single labels.
pub const MAX_LABELS_PER_OWNER: usize = 32 + 255 + 512 + 11;

/// Local policy caps (receiver-side, not protocol law). A
/// canonical pull filter is built with 8 Bloom keys; more keys
/// only add per-check work, so admission caps them.
pub const MAX_FILTER_KEYS: usize = 32;
/// Local policy cap on Bloom bit length accepted in one filter.
pub const MAX_FILTER_BIT_LEN: u64 = 65_536;
/// Local policy cap on restart RLE run count accepted.
pub const MAX_RESTART_RUNS: usize = 1_024;
/// Local policy cap on restart raw-offset bit length accepted.
pub const MAX_RESTART_RAW_BIT_LEN: u64 = 8_192;

/// Shred-version gate (local receiver policy shaped on the
/// canonical peer filter: peers whose contact-info shred
/// version differs from the cluster's are not usable TVU/gossip
/// peers). `0` is the unknown/unset sentinel, never a real
/// cluster version: a gate constructed with expected `0` is
/// treated as [`ShredVersionGate::Disabled`] rather than
/// rejecting every known version. Only values that carry a
/// shred version (contact info, legacy contact info, restart
/// values) are gated at admission; other values are filtered
/// at peer/selection time via their owner's contact info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShredVersionGate {
    #[default]
    Disabled,
    /// Accept the expected version or unknown (`0`), matching
    /// the canonical peer-list filter shape.
    ExactOrUnknown(u16),
    /// Accept only the expected version; unknown (`0`) rejects.
    /// Stricter than the canonical peer filter; for
    /// validator-ready admission once the cluster version is
    /// known from a trusted source.
    Exact(u16),
}

impl ShredVersionGate {
    /// Enforced expected version, `None` when disabled or the
    /// expected value is the unknown sentinel.
    pub fn expected(&self) -> Option<u16> {
        match self {
            Self::Disabled => None,
            Self::ExactOrUnknown(v) | Self::Exact(v) => (*v != 0).then_some(*v),
        }
    }
    pub fn allows(&self, got: u16) -> bool {
        match self.expected() {
            None => true,
            Some(expected) => {
                got == expected || (matches!(self, Self::ExactOrUnknown(_)) && got == 0)
            }
        }
    }
}

/// Normalized contact-info view over modern (11) and legacy
/// (0) values: the fields peer selection actually needs.
/// `gossip_socket` is `None` when absent or unusable (zero
/// port, or a non-public IP under the same public-only policy
/// modern contact info uses — legacy values previously
/// let a loopback/private gossip socket through, so a legacy
/// entry could steer dials where a modern one could not);
/// such a peer is known but not dialable, and peer
/// eligibility requires a socket. A local-cluster caller that
/// needs private endpoints must opt in explicitly elsewhere;
/// this view never silently widens to private addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactInfoView {
    pub owner: [u8; 32],
    pub wallclock: u64,
    /// Modern contact-info outset; `None` for legacy.
    pub outset: Option<u64>,
    pub shred_version: u16,
    pub gossip_socket: Option<SocketAddr>,
    pub legacy: bool,
    pub socket_count: usize,
}

/// Errors from this module. Every variant is a fail-closed
/// rejection: no partial value is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GossipCrdsError {
    /// Datagram longer than the 1,232-byte UDP ceiling.
    OversizedDatagram(usize),
    /// Input ended before the grammar was satisfied.
    Truncated { needed: usize, available: usize },
    /// Bytes remained after an exact-consumption parse.
    TrailingBytes(usize),
    /// CRDS discriminant outside 0..=13.
    UnknownCrdsVariant(u32),
    /// Recognised variant whose payload grammar is not pinned
    /// in this tree; rejected explicitly, never length-guessed.
    UnsupportedCrdsVariant {
        discriminant: u32,
        reason: &'static str,
    },
    /// Indexed variant index at or above its bound.
    IndexOutOfRange {
        discriminant: u32,
        index: u32,
        limit: u32,
    },
    /// Sanitize rule from the pinned source violated.
    Sanitize(&'static str),
    /// Local receiver-policy bound exceeded (labelled policy,
    /// not canonical sanitize).
    BoundExceeded(&'static str),
    /// Gossip message discriminant was not the expected kind.
    WrongMessageKind { expected: u32, got: u32 },
    /// Datagram discriminant was neither PullResponse (1) nor
    /// PushMessage (2) where a values message was required.
    NotValuesMessage(u32),
    /// PullRequest caller value was not LegacyContactInfo (0)
    /// or ContactInfo (11), per protocol sanitize.
    CallerNotContactInfo(u32),
    /// LEB128 varint was not in canonical shortest form, or
    /// overflowed its target type.
    NonCanonicalVarint,
    /// Bincode `Option` tag other than 0 or 1.
    InvalidOptionTag(u8),
    /// Nested enum discriminant outside its pinned range.
    InvalidEnumDiscriminant { what: &'static str, got: u32 },
    /// Signature does not verify under the owner pubkey.
    SignatureInvalid,
    /// Flate2 EpochSlots slot expansion requested; inflation
    /// is not implemented in this tree.
    UnsupportedFlate2Inflation,
    /// Error delegated from the `canonical_net` subset parser.
    Canonical(CanonicalNetError),
    /// Localhost live-proof transport failure (bind/send/recv,
    /// unexpected source address, oversized datagram). The
    /// harness is loopback-only; this never wraps a peer error.
    LocalhostTransport(&'static str),
}

impl fmt::Display for GossipCrdsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedDatagram(n) => write!(f, "datagram of {n} bytes exceeds UDP ceiling"),
            Self::Truncated { needed, available } => {
                write!(f, "truncated: needed {needed} bytes, {available} available")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes after exact parse"),
            Self::UnknownCrdsVariant(d) => write!(f, "unknown CRDS variant {d}"),
            Self::UnsupportedCrdsVariant {
                discriminant,
                reason,
            } => write!(f, "CRDS variant {discriminant} unsupported: {reason}"),
            Self::IndexOutOfRange {
                discriminant,
                index,
                limit,
            } => write!(
                f,
                "CRDS variant {discriminant} index {index} at or above limit {limit}"
            ),
            Self::Sanitize(why) => write!(f, "sanitize failed: {why}"),
            Self::BoundExceeded(why) => write!(f, "local bound exceeded: {why}"),
            Self::WrongMessageKind { expected, got } => {
                write!(f, "expected gossip message kind {expected}, got {got}")
            }
            Self::NotValuesMessage(got) => {
                write!(f, "gossip message kind {got} is not pull-response/push")
            }
            Self::CallerNotContactInfo(d) => {
                write!(f, "pull caller variant {d} is not contact info")
            }
            Self::NonCanonicalVarint => write!(f, "non-canonical varint"),
            Self::InvalidOptionTag(t) => write!(f, "invalid option tag {t}"),
            Self::InvalidEnumDiscriminant { what, got } => {
                write!(f, "invalid {what} discriminant {got}")
            }
            Self::SignatureInvalid => write!(f, "signature does not verify"),
            Self::UnsupportedFlate2Inflation => {
                write!(f, "flate2 epoch-slots inflation not implemented")
            }
            Self::Canonical(e) => write!(f, "canonical subset error: {e:?}"),
            Self::LocalhostTransport(why) => write!(f, "localhost transport: {why}"),
        }
    }
}

impl std::error::Error for GossipCrdsError {}

impl From<CanonicalNetError> for GossipCrdsError {
    fn from(e: CanonicalNetError) -> Self {
        Self::Canonical(e)
    }
}

type Result<T> = std::result::Result<T, GossipCrdsError>;

/// Bounded cursor over one input slice. Every read checks the
/// remaining length first; counts are checked against the
/// remaining bytes before any allocation sized by them.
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
    fn exact(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(GossipCrdsError::Truncated {
                needed: n,
                available: self.remaining(),
            });
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.exact(1)?[0])
    }
    fn u16_le(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.exact(2)?.try_into().expect("2")))
    }
    fn u32_le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.exact(4)?.try_into().expect("4")))
    }
    fn u64_le(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.exact(8)?.try_into().expect("8")))
    }
    fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.exact(32)?.try_into().expect("32"))
    }
    fn array64(&mut self) -> Result<[u8; 64]> {
        Ok(self.exact(64)?.try_into().expect("64"))
    }
    /// Reads a bincode `u64` element count and proves that many
    /// minimum-size elements fit in the remaining bytes before
    /// the caller allocates anything sized by the count.
    fn count(&mut self, min_elem_bytes: usize) -> Result<usize> {
        let count = self.u64_le()?;
        let fits = match self.remaining().checked_div(min_elem_bytes) {
            Some(capacity) => count <= capacity as u64,
            None => count <= self.remaining() as u64,
        };
        if !fits {
            return Err(GossipCrdsError::Truncated {
                needed: usize::try_from(count.saturating_mul(min_elem_bytes as u64))
                    .unwrap_or(usize::MAX),
                available: self.remaining(),
            });
        }
        usize::try_from(count).map_err(|_| GossipCrdsError::BoundExceeded("count overflow"))
    }
    /// Canonical unsigned LEB128 `u16` (`solana-serde-varint`
    /// shape): shortest form only, value must fit `u16`.
    fn varint_u16(&mut self) -> Result<u16> {
        let mut value: u32 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            let low = u32::from(byte & 0x7f);
            if shift >= 21 || (shift == 14 && low > 0x03) {
                return Err(GossipCrdsError::NonCanonicalVarint);
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                // Shortest form: a multi-byte encoding must not
                // end in a zero group.
                if shift > 0 && low == 0 {
                    return Err(GossipCrdsError::NonCanonicalVarint);
                }
                return u16::try_from(value).map_err(|_| GossipCrdsError::NonCanonicalVarint);
            }
            shift += 7;
            if shift > 14 {
                return Err(GossipCrdsError::NonCanonicalVarint);
            }
        }
    }
    fn option_u32(&mut self) -> Result<Option<u32>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32_le()?)),
            tag => Err(GossipCrdsError::InvalidOptionTag(tag)),
        }
    }
}

fn sanitize_wallclock(wallclock: u64) -> Result<()> {
    if wallclock >= CRDS_MAX_WALLCLOCK {
        Err(GossipCrdsError::Sanitize("wallclock >= 10^15"))
    } else {
        Ok(())
    }
}

/// Slot bound. Canonical for EpochSlots `first_slot`; a
/// labelled local/secondary bound for DuplicateShred and
/// restart slots, whose pinned sanitize does not check slots.
fn sanitize_slot(slot: u64) -> Result<()> {
    if slot >= CRDS_MAX_WALLCLOCK {
        Err(GossipCrdsError::Sanitize("slot >= 10^15"))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Variant classification
// ---------------------------------------------------------------------

/// How a variant's payload grammar is handled in this tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrammarStatus {
    /// Decoded by `canonical_net::parse_crds_value_prefix`.
    DecodedInCanonicalNet,
    /// Decoded by this module.
    DecodedHere,
    /// Recognised and framed, but the payload grammar is not
    /// pinned in this tree; full parse rejects with this reason.
    ExplicitlyRejected(&'static str),
}

/// Deprecation per `CrdsData::is_deprecated` (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeprecatedKind {
    Never,
    Always,
    /// LowestSlot is deprecated only at index >= 1 (its label
    /// ignores the index; sanitize in the subset forces 0).
    LowestSlotIndexNonZero,
}

/// Index field shape for indexed variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexSpec {
    /// Encoded width in bytes (1 for Vote/EpochSlots/LowestSlot,
    /// 2 for DuplicateShred).
    pub width_bytes: usize,
    /// Index must be strictly below this limit.
    pub limit: u32,
}

/// Static classification of one CRDS discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrdsVariantInfo {
    pub discriminant: u32,
    pub name: &'static str,
    pub deprecated: DeprecatedKind,
    pub index: Option<IndexSpec>,
    pub grammar: GrammarStatus,
}

const VOTE_REJECT_REASON: &str = "vote payload embeds a full transaction requiring vote-instruction parsing, \
     not pinned in this tree";

/// Classifies a CRDS discriminant 0..=13; `None` outside.
pub fn classify_crds_variant(discriminant: u32) -> Option<CrdsVariantInfo> {
    use DeprecatedKind::{Always, LowestSlotIndexNonZero, Never};
    use GrammarStatus::{DecodedHere, DecodedInCanonicalNet, ExplicitlyRejected};
    let idx = |width_bytes: usize, limit: u32| Some(IndexSpec { width_bytes, limit });
    Some(match discriminant {
        0 => CrdsVariantInfo {
            discriminant,
            name: "LegacyContactInfo",
            deprecated: Always,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        1 => CrdsVariantInfo {
            discriminant,
            name: "Vote",
            deprecated: Never,
            index: idx(1, u32::from(CRDS_MAX_VOTES)),
            grammar: ExplicitlyRejected(VOTE_REJECT_REASON),
        },
        2 => CrdsVariantInfo {
            discriminant,
            name: "LowestSlot",
            deprecated: LowestSlotIndexNonZero,
            index: idx(1, 256),
            grammar: DecodedInCanonicalNet,
        },
        3 => CrdsVariantInfo {
            discriminant,
            name: "LegacySnapshotHashes",
            deprecated: Always,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        4 => CrdsVariantInfo {
            discriminant,
            name: "AccountsHashes",
            deprecated: Always,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        5 => CrdsVariantInfo {
            discriminant,
            name: "EpochSlots",
            deprecated: Never,
            index: idx(1, u32::from(CRDS_MAX_EPOCH_SLOTS)),
            grammar: DecodedHere,
        },
        6 => CrdsVariantInfo {
            discriminant,
            name: "LegacyVersion",
            deprecated: Always,
            index: None,
            grammar: DecodedHere,
        },
        7 => CrdsVariantInfo {
            discriminant,
            name: "Version",
            deprecated: Always,
            index: None,
            grammar: DecodedHere,
        },
        8 => CrdsVariantInfo {
            discriminant,
            name: "NodeInstance",
            deprecated: Always,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        9 => CrdsVariantInfo {
            discriminant,
            name: "DuplicateShred",
            deprecated: Never,
            index: idx(2, u32::from(CRDS_MAX_DUPLICATE_SHREDS)),
            grammar: DecodedHere,
        },
        10 => CrdsVariantInfo {
            discriminant,
            name: "SnapshotHashes",
            deprecated: Never,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        11 => CrdsVariantInfo {
            discriminant,
            name: "ContactInfo",
            deprecated: Never,
            index: None,
            grammar: DecodedInCanonicalNet,
        },
        12 => CrdsVariantInfo {
            discriminant,
            name: "RestartLastVotedForkSlots",
            deprecated: Never,
            index: None,
            grammar: DecodedHere,
        },
        13 => CrdsVariantInfo {
            discriminant,
            name: "RestartHeaviestFork",
            deprecated: Never,
            index: None,
            grammar: DecodedHere,
        },
        _ => return None,
    })
}

/// Framing header of one CRDS value: signature, discriminant,
/// index (indexed variants), and owner pubkey. The owner is
/// the first payload field (after the index) in every pinned
/// variant, including Vote, so it can be read without claiming
/// a payload length. Wallclock is *not* exposed here: its
/// offset is variant-specific and, for Vote, sits after the
/// unpinned transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrdsValueHeader {
    pub signature: [u8; 64],
    pub discriminant: u32,
    pub index: Option<u32>,
    pub owner: [u8; 32],
}

impl CrdsValueHeader {
    /// Classification of this header's discriminant, or `None`
    /// when the discriminant is not a pinned variant. The fields
    /// are public, so a hand-built header can carry a discriminant
    /// [`parse_crds_value_header`] would have rejected; this is
    /// the fail-closed accessor for such headers.
    pub fn try_info(&self) -> Option<CrdsVariantInfo> {
        classify_crds_variant(self.discriminant)
    }

    /// Classification of this header's discriminant.
    ///
    /// # Panics
    ///
    /// Panics when the discriminant is not a pinned variant --
    /// only possible for a hand-built header, never for one from
    /// [`parse_crds_value_header`]. Use [`Self::try_info`] when
    /// the header did not come from the parser.
    pub fn info(&self) -> CrdsVariantInfo {
        self.try_info().expect("header discriminant is known")
    }

    /// Label for this header, or `None` when the header is not
    /// one the parser could have produced: unknown discriminant,
    /// a missing index on an indexed variant, an index at or past
    /// the variant's limit (which `label_for` would otherwise
    /// silently truncate into the label), or a stray index on a
    /// non-indexed variant. For LowestSlot the label ignores the
    /// encoded index, matching `CrdsValueLabel`, but the index
    /// must still be present and in range.
    pub fn try_label(&self) -> Option<CrdsLabel> {
        let info = self.try_info()?;
        match (info.index, self.index) {
            (Some(spec), Some(index)) if index < spec.limit => {}
            (None, None) => {}
            _ => return None,
        }
        label_for(self.discriminant, self.index, self.owner)
    }

    /// Label for this header. For LowestSlot the label ignores
    /// the encoded index, matching `CrdsValueLabel`.
    ///
    /// # Panics
    ///
    /// Panics when [`Self::try_label`] returns `None` -- only
    /// possible for a hand-built header, never for one from
    /// [`parse_crds_value_header`].
    pub fn label(&self) -> CrdsLabel {
        self.try_label().expect("header discriminant is known")
    }
}

/// Parses only the framing header of a CRDS value and validates
/// the index bound. This never guesses a payload length, so it
/// is safe on Vote values that full parsing must reject.
pub fn parse_crds_value_header(bytes: &[u8]) -> Result<CrdsValueHeader> {
    let mut reader = Reader::new(bytes);
    let signature = reader.array64()?;
    let discriminant = reader.u32_le()?;
    let info = classify_crds_variant(discriminant)
        .ok_or(GossipCrdsError::UnknownCrdsVariant(discriminant))?;
    let index = match info.index {
        Some(spec) => {
            let index = match spec.width_bytes {
                1 => u32::from(reader.u8()?),
                2 => u32::from(reader.u16_le()?),
                _ => unreachable!("pinned index widths are 1 or 2"),
            };
            // LowestSlot's subset sanitize forces index 0; the
            // header classifier only enforces the width limit
            // (256) and lets the subset parser decide.
            if index >= spec.limit {
                return Err(GossipCrdsError::IndexOutOfRange {
                    discriminant,
                    index,
                    limit: spec.limit,
                });
            }
            Some(index)
        }
        None => None,
    };
    let owner = reader.array32()?;
    Ok(CrdsValueHeader {
        signature,
        discriminant,
        index,
        owner,
    })
}

// ---------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------

/// CRDS table label: one label holds one value; one owner maps
/// to many labels. Variant order mirrors `CrdsValueLabel`
/// (3.0.8), which is *not* the wire discriminant order
/// (EpochSlots precedes AccountsHashes here). Indexed labels:
/// Vote, EpochSlots, DuplicateShred; all others are single
/// per owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrdsLabel {
    LegacyContactInfo([u8; 32]),
    Vote(u8, [u8; 32]),
    LowestSlot([u8; 32]),
    LegacySnapshotHashes([u8; 32]),
    EpochSlots(u8, [u8; 32]),
    AccountsHashes([u8; 32]),
    LegacyVersion([u8; 32]),
    Version([u8; 32]),
    NodeInstance([u8; 32]),
    DuplicateShred(u16, [u8; 32]),
    SnapshotHashes([u8; 32]),
    ContactInfo([u8; 32]),
    RestartLastVotedForkSlots([u8; 32]),
    RestartHeaviestFork([u8; 32]),
}

impl CrdsLabel {
    pub fn pubkey(&self) -> [u8; 32] {
        match self {
            Self::LegacyContactInfo(k)
            | Self::Vote(_, k)
            | Self::LowestSlot(k)
            | Self::LegacySnapshotHashes(k)
            | Self::EpochSlots(_, k)
            | Self::AccountsHashes(k)
            | Self::LegacyVersion(k)
            | Self::Version(k)
            | Self::NodeInstance(k)
            | Self::DuplicateShred(_, k)
            | Self::SnapshotHashes(k)
            | Self::ContactInfo(k)
            | Self::RestartLastVotedForkSlots(k)
            | Self::RestartHeaviestFork(k) => *k,
        }
    }
    /// Wire discriminant this label corresponds to.
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::LegacyContactInfo(_) => 0,
            Self::Vote(..) => 1,
            Self::LowestSlot(_) => 2,
            Self::LegacySnapshotHashes(_) => 3,
            Self::AccountsHashes(_) => 4,
            Self::EpochSlots(..) => 5,
            Self::LegacyVersion(_) => 6,
            Self::Version(_) => 7,
            Self::NodeInstance(_) => 8,
            Self::DuplicateShred(..) => 9,
            Self::SnapshotHashes(_) => 10,
            Self::ContactInfo(_) => 11,
            Self::RestartLastVotedForkSlots(_) => 12,
            Self::RestartHeaviestFork(_) => 13,
        }
    }
}

fn label_for(discriminant: u32, index: Option<u32>, owner: [u8; 32]) -> Option<CrdsLabel> {
    Some(match discriminant {
        0 => CrdsLabel::LegacyContactInfo(owner),
        1 => CrdsLabel::Vote(index? as u8, owner),
        2 => CrdsLabel::LowestSlot(owner),
        3 => CrdsLabel::LegacySnapshotHashes(owner),
        4 => CrdsLabel::AccountsHashes(owner),
        5 => CrdsLabel::EpochSlots(index? as u8, owner),
        6 => CrdsLabel::LegacyVersion(owner),
        7 => CrdsLabel::Version(owner),
        8 => CrdsLabel::NodeInstance(owner),
        9 => CrdsLabel::DuplicateShred(index? as u16, owner),
        10 => CrdsLabel::SnapshotHashes(owner),
        11 => CrdsLabel::ContactInfo(owner),
        12 => CrdsLabel::RestartLastVotedForkSlots(owner),
        13 => CrdsLabel::RestartHeaviestFork(owner),
        _ => return None,
    })
}

// ---------------------------------------------------------------------
// BitVec grammar (secondary-corroborated; see module docs)
// ---------------------------------------------------------------------

/// `bv::BitVec<u8>` as decoded here: byte blocks plus a bit
/// length. Bit `i` is bit `i % 8`, LSB-first, of block `i / 8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitVecU8 {
    pub blocks: Vec<u8>,
    pub bit_len: u64,
}

impl BitVecU8 {
    pub fn get(&self, index: u64) -> bool {
        // Defensive against manually constructed invariant
        // violations (bit_len beyond block capacity).
        if index >= self.bit_len.min(self.blocks.len() as u64 * 8) {
            return false;
        }
        match self.blocks.get((index / 8) as usize) {
            Some(byte) => byte & (1u8 << (index % 8)) != 0,
            None => false,
        }
    }
    pub fn count_set(&self) -> u64 {
        let cap = self.bit_len.min(self.blocks.len() as u64 * 8);
        (0..cap).filter(|i| self.get(*i)).count() as u64
    }
}

fn read_bitvec_u8(reader: &mut Reader) -> Result<BitVecU8> {
    let blocks = match reader.u8()? {
        0 => Vec::new(),
        1 => {
            let count = reader.count(1)?;
            reader.exact(count)?.to_vec()
        }
        tag => return Err(GossipCrdsError::InvalidOptionTag(tag)),
    };
    let bit_len = reader.u64_le()?;
    if bit_len > blocks.len() as u64 * 8 {
        return Err(GossipCrdsError::Sanitize(
            "bitvec bit_len exceeds block capacity",
        ));
    }
    Ok(BitVecU8 { blocks, bit_len })
}

fn read_bitvec_u64(reader: &mut Reader) -> Result<(Vec<u64>, u64)> {
    let blocks = match reader.u8()? {
        0 => Vec::new(),
        1 => {
            let count = reader.count(8)?;
            let mut blocks = Vec::with_capacity(count);
            for _ in 0..count {
                blocks.push(reader.u64_le()?);
            }
            blocks
        }
        tag => return Err(GossipCrdsError::InvalidOptionTag(tag)),
    };
    let bit_len = reader.u64_le()?;
    if bit_len > blocks.len() as u64 * 64 {
        return Err(GossipCrdsError::Sanitize(
            "bitvec bit_len exceeds block capacity",
        ));
    }
    Ok((blocks, bit_len))
}

// ---------------------------------------------------------------------
// Remaining variant payloads
// ---------------------------------------------------------------------

/// LegacyVersion (6): `from`, `wallclock`, then
/// `LegacyVersion1 { major, minor, patch, commit: Option<u32> }`.
/// Note wallclock precedes the version fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyVersionValue {
    pub from: [u8; 32],
    pub wallclock: u64,
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub commit: Option<u32>,
}

/// Version (7): `from`, `wallclock`, then `LegacyVersion2`
/// (LegacyVersion1 fields plus `feature_set`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionValue {
    pub from: [u8; 32],
    pub wallclock: u64,
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub commit: Option<u32>,
    pub feature_set: u32,
}

/// One `CompressedSlots` entry inside EpochSlots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressedSlotsEntry {
    /// Discriminant 0. Compressed bytes preserved raw; never
    /// inflated in this tree.
    Flate2 {
        first_slot: u64,
        num: u64,
        compressed: Vec<u8>,
    },
    /// Discriminant 1. Bit `i` set means slot `first_slot + i`
    /// is present, for `i < num`.
    Uncompressed {
        first_slot: u64,
        num: u64,
        bits: BitVecU8,
    },
}

impl CompressedSlotsEntry {
    pub fn first_slot(&self) -> u64 {
        match self {
            Self::Flate2 { first_slot, .. } | Self::Uncompressed { first_slot, .. } => *first_slot,
        }
    }
    pub fn num(&self) -> u64 {
        match self {
            Self::Flate2 { num, .. } | Self::Uncompressed { num, .. } => *num,
        }
    }
    /// Expands present slots. Uncompressed only; Flate2 returns
    /// [`GossipCrdsError::UnsupportedFlate2Inflation`] rather
    /// than guessing. Bounded by `num < MAX_SLOTS_PER_ENTRY`,
    /// checked at parse time.
    pub fn slots(&self) -> Result<Vec<u64>> {
        match self {
            Self::Flate2 { .. } => Err(GossipCrdsError::UnsupportedFlate2Inflation),
            Self::Uncompressed {
                first_slot,
                num,
                bits,
            } => {
                // A directly constructed entry can carry
                // num/bit_len far beyond its blocks; iterating to
                // num would hang on bits that cannot exist. Parse
                // already enforces num < MAX_SLOTS_PER_ENTRY and
                // num <= bit_len <= block capacity.
                let limit = (*num)
                    .min(bits.bit_len)
                    .min(bits.blocks.len() as u64 * 8)
                    .min(MAX_SLOTS_PER_ENTRY);
                let mut out = Vec::new();
                for i in 0..limit {
                    if bits.get(i) {
                        let slot = first_slot
                            .checked_add(i)
                            .ok_or(GossipCrdsError::Sanitize("epoch slot overflow"))?;
                        sanitize_slot(slot)?;
                        out.push(slot);
                    }
                }
                Ok(out)
            }
        }
    }
}

/// EpochSlots (5) payload after the index byte:
/// `from`, `slots: Vec<CompressedSlots>`, `wallclock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSlotsValue {
    pub from: [u8; 32],
    pub entries: Vec<CompressedSlotsEntry>,
    pub wallclock: u64,
}

/// Local cap on total slots one
/// [`EpochSlotsValue::uncompressed_slots`] call may expand.
/// Each entry is already below `MAX_SLOTS_PER_ENTRY`, but a
/// value holding many entries (or a directly constructed one)
/// must not expand without an absolute bound.
pub const HARD_MAX_EPOCH_SLOTS_EXPANSION: usize = 65_536;

impl EpochSlotsValue {
    /// Slots from every uncompressed entry, in entry order.
    /// Fails explicitly if any entry is Flate2-compressed, or
    /// if the total expansion would exceed
    /// [`HARD_MAX_EPOCH_SLOTS_EXPANSION`] (checked against each
    /// entry's `num` upper bound before expanding it).
    pub fn uncompressed_slots(&self) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        for entry in &self.entries {
            if out.len().saturating_add(entry.num() as usize) > HARD_MAX_EPOCH_SLOTS_EXPANSION {
                return Err(GossipCrdsError::BoundExceeded(
                    "epoch slots total expansion exceeds local cap",
                ));
            }
            out.extend(entry.slots()?);
        }
        Ok(out)
    }
}

/// DuplicateShred (9) payload after the `u16` index. Header
/// before the chunk bytes is 63 bytes including the chunk
/// length prefix, matching `DUPLICATE_SHRED_HEADER_SIZE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateShredValue {
    pub from: [u8; 32],
    pub wallclock: u64,
    pub slot: u64,
    /// Preserved as data; construction sets 0, sanitize does
    /// not require 0 in the pinned source.
    pub unused: u32,
    /// `ShredType` wire byte: 165 (Data) or 90 (Code) only.
    pub shred_type: u8,
    pub num_chunks: u8,
    pub chunk_index: u8,
    pub chunk: Vec<u8>,
}

/// Restart slot offsets. Selected offset `i` denotes slot
/// `last_voted_slot - i`; underflow denotes no slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotsOffsets {
    /// Discriminant 0: run lengths alternating
    /// selected/unselected, starting with selected.
    RunLengthEncoding(Vec<u16>),
    /// Discriminant 1: raw bit vector.
    RawOffsets(BitVecU8),
}

impl SlotsOffsets {
    /// Selected offsets in increasing offset order, bounded by
    /// [`RESTART_MAX_SLOTS`] selected entries.
    pub fn selected_offsets(&self) -> Vec<u64> {
        let mut out = Vec::new();
        match self {
            Self::RunLengthEncoding(runs) => {
                let mut offset: u64 = 0;
                for (run_idx, run) in runs.iter().enumerate() {
                    let run = u64::from(*run);
                    // Parse caps total offsets at
                    // RESTART_MAX_SLOTS; a directly constructed
                    // run list must not emit offsets at or beyond
                    // it (they denote no canonical slot).
                    if offset >= RESTART_MAX_SLOTS as u64 {
                        return out;
                    }
                    if run_idx % 2 == 0 {
                        for i in 0..run {
                            if out.len() >= RESTART_MAX_SLOTS
                                || offset + i >= RESTART_MAX_SLOTS as u64
                            {
                                return out;
                            }
                            out.push(offset + i);
                        }
                    }
                    offset = offset.saturating_add(run);
                }
            }
            Self::RawOffsets(bits) => {
                // Bit_len beyond block capacity (only
                // possible by direct construction) must not make
                // this loop run over bits that cannot exist.
                let limit = bits
                    .bit_len
                    .min(bits.blocks.len() as u64 * 8)
                    .min(RESTART_MAX_SLOTS as u64);
                for i in 0..limit {
                    if bits.get(i) {
                        if out.len() >= RESTART_MAX_SLOTS {
                            return out;
                        }
                        out.push(i);
                    }
                }
            }
        }
        out
    }
}

/// RestartLastVotedForkSlots (12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartLastVotedForkSlotsValue {
    pub from: [u8; 32],
    pub wallclock: u64,
    pub offsets: SlotsOffsets,
    pub last_voted_slot: u64,
    pub last_voted_hash: [u8; 32],
    pub shred_version: u16,
}

impl RestartLastVotedForkSlotsValue {
    /// Voted slots at or above `min_slot`, ascending. Mirrors
    /// the pinned `to_slots`: offsets map through
    /// `last_voted_slot - offset`, stopping at underflow.
    pub fn to_slots(&self, min_slot: u64) -> Vec<u64> {
        let mut slots: Vec<u64> = Vec::new();
        for offset in self.offsets.selected_offsets() {
            match self.last_voted_slot.checked_sub(offset) {
                Some(slot) if slot >= min_slot => slots.push(slot),
                Some(_) => break,
                None => break,
            }
        }
        slots.reverse();
        slots
    }
}

/// RestartHeaviestFork (13): fixed 90-byte payload after the
/// discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartHeaviestForkValue {
    pub from: [u8; 32],
    pub wallclock: u64,
    pub last_slot: u64,
    pub last_slot_hash: [u8; 32],
    pub observed_stake: u64,
    pub shred_version: u16,
}

/// Payloads decoded by this module (the `canonical_net`
/// remainder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemainingCrdsData {
    EpochSlots {
        index: u8,
        value: EpochSlotsValue,
    },
    LegacyVersion(LegacyVersionValue),
    Version(VersionValue),
    DuplicateShred {
        index: u16,
        value: DuplicateShredValue,
    },
    RestartLastVotedForkSlots(RestartLastVotedForkSlotsValue),
    RestartHeaviestFork(RestartHeaviestForkValue),
}

impl RemainingCrdsData {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::EpochSlots { .. } => 5,
            Self::LegacyVersion(_) => 6,
            Self::Version(_) => 7,
            Self::DuplicateShred { .. } => 9,
            Self::RestartLastVotedForkSlots(_) => 12,
            Self::RestartHeaviestFork(_) => 13,
        }
    }
    pub fn pubkey(&self) -> [u8; 32] {
        match self {
            Self::EpochSlots { value, .. } => value.from,
            Self::LegacyVersion(v) => v.from,
            Self::Version(v) => v.from,
            Self::DuplicateShred { value, .. } => value.from,
            Self::RestartLastVotedForkSlots(v) => v.from,
            Self::RestartHeaviestFork(v) => v.from,
        }
    }
    pub fn wallclock(&self) -> u64 {
        match self {
            Self::EpochSlots { value, .. } => value.wallclock,
            Self::LegacyVersion(v) => v.wallclock,
            Self::Version(v) => v.wallclock,
            Self::DuplicateShred { value, .. } => value.wallclock,
            Self::RestartLastVotedForkSlots(v) => v.wallclock,
            Self::RestartHeaviestFork(v) => v.wallclock,
        }
    }
    pub fn label(&self) -> CrdsLabel {
        let index = match self {
            Self::EpochSlots { index, .. } => Some(u32::from(*index)),
            Self::DuplicateShred { index, .. } => Some(u32::from(*index)),
            _ => None,
        };
        label_for(self.discriminant(), index, self.pubkey()).expect("known discriminant")
    }
}

fn parse_epoch_slots(reader: &mut Reader) -> Result<RemainingCrdsData> {
    let index = reader.u8()?;
    // Limit 255 equals u8::MAX, so "at or above limit" is ==.
    if index == CRDS_MAX_EPOCH_SLOTS {
        return Err(GossipCrdsError::IndexOutOfRange {
            discriminant: 5,
            index: u32::from(index),
            limit: u32::from(CRDS_MAX_EPOCH_SLOTS),
        });
    }
    let from = reader.array32()?;
    // Minimum entry: disc(4) + first_slot(8) + num(8) + at
    // least a 1-byte length/tag = 21.
    let entry_count = reader.count(21)?;
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let entry_disc = reader.u32_le()?;
        let first_slot = reader.u64_le()?;
        sanitize_slot(first_slot)?;
        let num = reader.u64_le()?;
        if num >= MAX_SLOTS_PER_ENTRY {
            return Err(GossipCrdsError::Sanitize(
                "epoch slots num >= MAX_SLOTS_PER_ENTRY",
            ));
        }
        let entry = match entry_disc {
            0 => {
                let len = reader.count(1)?;
                let compressed = reader.exact(len)?.to_vec();
                CompressedSlotsEntry::Flate2 {
                    first_slot,
                    num,
                    compressed,
                }
            }
            1 => {
                let bits = read_bitvec_u8(reader)?;
                // Local bound: bits beyond `num` cannot denote
                // slots, and `num` beyond the bit length would
                // claim unknown slots. Reject rather than guess.
                if num > bits.bit_len {
                    return Err(GossipCrdsError::BoundExceeded(
                        "epoch slots num exceeds bit length",
                    ));
                }
                // Set bits at or beyond `num` denote no
                // slot; a canonical construction never emits
                // them, and carrying them only lets two
                // encodings claim different bytes for one slot
                // set. Reject rather than ignore.
                if (num..bits.bit_len).any(|i| bits.get(i)) {
                    return Err(GossipCrdsError::BoundExceeded(
                        "epoch slots bits set beyond num",
                    ));
                }
                CompressedSlotsEntry::Uncompressed {
                    first_slot,
                    num,
                    bits,
                }
            }
            other => {
                return Err(GossipCrdsError::InvalidEnumDiscriminant {
                    what: "CompressedSlots",
                    got: other,
                });
            }
        };
        entries.push(entry);
    }
    let wallclock = reader.u64_le()?;
    sanitize_wallclock(wallclock)?;
    Ok(RemainingCrdsData::EpochSlots {
        index,
        value: EpochSlotsValue {
            from,
            entries,
            wallclock,
        },
    })
}

fn parse_duplicate_shred(reader: &mut Reader) -> Result<RemainingCrdsData> {
    let index = reader.u16_le()?;
    if index >= CRDS_MAX_DUPLICATE_SHREDS {
        return Err(GossipCrdsError::IndexOutOfRange {
            discriminant: 9,
            index: u32::from(index),
            limit: u32::from(CRDS_MAX_DUPLICATE_SHREDS),
        });
    }
    let from = reader.array32()?;
    let wallclock = reader.u64_le()?;
    sanitize_wallclock(wallclock)?;
    let slot = reader.u64_le()?;
    sanitize_slot(slot)?;
    let unused = reader.u32_le()?;
    let shred_type = reader.u8()?;
    if shred_type != 165 && shred_type != 90 {
        return Err(GossipCrdsError::Sanitize(
            "duplicate shred type byte is not Data(165) or Code(90)",
        ));
    }
    let num_chunks = reader.u8()?;
    let chunk_index = reader.u8()?;
    if chunk_index >= num_chunks {
        return Err(GossipCrdsError::Sanitize(
            "duplicate shred chunk_index >= num_chunks",
        ));
    }
    let chunk_len = reader.count(1)?;
    if chunk_len > DUPLICATE_SHRED_MAX_PAYLOAD_BYTES {
        return Err(GossipCrdsError::BoundExceeded(
            "duplicate shred chunk exceeds payload cap",
        ));
    }
    let chunk = reader.exact(chunk_len)?.to_vec();
    Ok(RemainingCrdsData::DuplicateShred {
        index,
        value: DuplicateShredValue {
            from,
            wallclock,
            slot,
            unused,
            shred_type,
            num_chunks,
            chunk_index,
            chunk,
        },
    })
}

fn parse_restart_last_voted(reader: &mut Reader) -> Result<RemainingCrdsData> {
    let from = reader.array32()?;
    let wallclock = reader.u64_le()?;
    sanitize_wallclock(wallclock)?;
    let offsets_disc = reader.u32_le()?;
    let offsets = match offsets_disc {
        0 => {
            let run_count = reader.count(1)?;
            if run_count > MAX_RESTART_RUNS {
                return Err(GossipCrdsError::BoundExceeded(
                    "restart RLE run count exceeds local cap",
                ));
            }
            let mut runs = Vec::with_capacity(run_count);
            let mut total: u64 = 0;
            for _ in 0..run_count {
                let run = reader.varint_u16()?;
                total = total.saturating_add(u64::from(run));
                if total > RESTART_MAX_SLOTS as u64 {
                    return Err(GossipCrdsError::BoundExceeded(
                        "restart RLE total offsets exceeds MAX_SLOTS",
                    ));
                }
                runs.push(run);
            }
            SlotsOffsets::RunLengthEncoding(runs)
        }
        1 => {
            let bits = read_bitvec_u8(reader)?;
            if bits.bit_len > MAX_RESTART_RAW_BIT_LEN {
                return Err(GossipCrdsError::BoundExceeded(
                    "restart raw offsets bit length exceeds local cap",
                ));
            }
            SlotsOffsets::RawOffsets(bits)
        }
        other => {
            return Err(GossipCrdsError::InvalidEnumDiscriminant {
                what: "SlotsOffsets",
                got: other,
            });
        }
    };
    let last_voted_slot = reader.u64_le()?;
    sanitize_slot(last_voted_slot)?;
    let last_voted_hash = reader.array32()?;
    let shred_version = reader.u16_le()?;
    Ok(RemainingCrdsData::RestartLastVotedForkSlots(
        RestartLastVotedForkSlotsValue {
            from,
            wallclock,
            offsets,
            last_voted_slot,
            last_voted_hash,
            shred_version,
        },
    ))
}

/// Parses one remaining-variant payload (discriminant already
/// consumed by the caller is *not* assumed; `reader` must be
/// positioned at the discriminant).
fn parse_remaining_data(reader: &mut Reader) -> Result<RemainingCrdsData> {
    let discriminant = reader.u32_le()?;
    match discriminant {
        5 => parse_epoch_slots(reader),
        6 => {
            let from = reader.array32()?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            Ok(RemainingCrdsData::LegacyVersion(LegacyVersionValue {
                from,
                wallclock,
                major: reader.u16_le()?,
                minor: reader.u16_le()?,
                patch: reader.u16_le()?,
                commit: reader.option_u32()?,
            }))
        }
        7 => {
            let from = reader.array32()?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            Ok(RemainingCrdsData::Version(VersionValue {
                from,
                wallclock,
                major: reader.u16_le()?,
                minor: reader.u16_le()?,
                patch: reader.u16_le()?,
                commit: reader.option_u32()?,
                feature_set: reader.u32_le()?,
            }))
        }
        9 => parse_duplicate_shred(reader),
        12 => parse_restart_last_voted(reader),
        13 => {
            let from = reader.array32()?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            let last_slot = reader.u64_le()?;
            sanitize_slot(last_slot)?;
            Ok(RemainingCrdsData::RestartHeaviestFork(
                RestartHeaviestForkValue {
                    from,
                    wallclock,
                    last_slot,
                    last_slot_hash: reader.array32()?,
                    observed_stake: reader.u64_le()?,
                    shred_version: reader.u16_le()?,
                },
            ))
        }
        1 => Err(GossipCrdsError::UnsupportedCrdsVariant {
            discriminant: 1,
            reason: VOTE_REJECT_REASON,
        }),
        other => Err(GossipCrdsError::UnknownCrdsVariant(other)),
    }
}

// ---------------------------------------------------------------------
// Unified CRDS value
// ---------------------------------------------------------------------

/// Any CRDS payload this tree can decode: the `canonical_net`
/// subset plus this module's remainder. Vote is absent by
/// design (explicit rejection, see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyCrdsData {
    Subset(CrdsDataSubset),
    Remaining(RemainingCrdsData),
}

impl AnyCrdsData {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::Subset(d) => d.discriminant(),
            Self::Remaining(d) => d.discriminant(),
        }
    }
    pub fn pubkey(&self) -> [u8; 32] {
        match self {
            Self::Subset(d) => d.pubkey(),
            Self::Remaining(d) => d.pubkey(),
        }
    }
    pub fn wallclock(&self) -> u64 {
        match self {
            Self::Subset(d) => d.wallclock(),
            Self::Remaining(d) => d.wallclock(),
        }
    }
    pub fn label(&self) -> CrdsLabel {
        match self {
            Self::Subset(d) => label_for(d.discriminant(), None, d.pubkey())
                .expect("subset discriminants are single-label"),
            Self::Remaining(d) => d.label(),
        }
    }
    /// ContactInfo outset, for the merge special case.
    pub fn outset(&self) -> Option<u64> {
        match self {
            Self::Subset(CrdsDataSubset::ContactInfo(ci)) => Some(ci.outset),
            _ => None,
        }
    }
    /// Shred version carried by this value, if its variant has
    /// one (contact info, legacy contact info, restart values).
    pub fn shred_version(&self) -> Option<u16> {
        match self {
            Self::Subset(CrdsDataSubset::ContactInfo(ci)) => Some(ci.shred_version),
            Self::Subset(CrdsDataSubset::LegacyContactInfo(ci)) => Some(ci.shred_version),
            Self::Remaining(RemainingCrdsData::RestartLastVotedForkSlots(v)) => {
                Some(v.shred_version)
            }
            Self::Remaining(RemainingCrdsData::RestartHeaviestFork(v)) => Some(v.shred_version),
            _ => None,
        }
    }
    /// Normalized contact-info view; `None` for non-contact
    /// variants.
    pub fn contact_info_view(&self) -> Option<ContactInfoView> {
        match self {
            Self::Subset(CrdsDataSubset::ContactInfo(ci)) => Some(ContactInfoView {
                owner: ci.pubkey,
                wallclock: ci.wallclock,
                outset: Some(ci.outset),
                shred_version: ci.shred_version,
                gossip_socket: ci.socket(0),
                legacy: false,
                socket_count: ci.sockets.len(),
            }),
            Self::Subset(CrdsDataSubset::LegacyContactInfo(ci)) => Some(ContactInfoView {
                owner: ci.id,
                wallclock: ci.wallclock,
                outset: None,
                shred_version: ci.shred_version,
                gossip_socket: (ci.gossip.port() != 0
                    && !ci.gossip.ip().is_unspecified()
                    && !ci.gossip.ip().is_multicast()
                    && is_public_ip(ci.gossip.ip()))
                .then_some(ci.gossip),
                legacy: true,
                socket_count: 10,
            }),
            _ => None,
        }
    }
    /// NodeInstance `(timestamp, token)`, for the 2.2-profile
    /// merge special case.
    pub fn node_instance(&self) -> Option<(u64, u64)> {
        match self {
            Self::Subset(CrdsDataSubset::NodeInstance {
                timestamp, token, ..
            }) => Some((*timestamp, *token)),
            _ => None,
        }
    }
}

/// One parsed CRDS value from either grammar half, with its
/// identity hash `SHA256(signature || CrdsData bytes)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyCrdsValue {
    pub signature: [u8; 64],
    pub data: AnyCrdsData,
    pub identity_hash: [u8; 32],
}

impl AnyCrdsValue {
    pub fn merge_candidate(&self) -> MergeCandidate {
        MergeCandidate {
            label: self.data.label(),
            wallclock: self.data.wallclock(),
            identity_hash: self.identity_hash,
            outset: self.data.outset(),
            node_instance: self.data.node_instance(),
        }
    }
}

/// CRDS identity hash over the exact value bytes
/// (`signature || serialized CrdsData`).
pub fn crds_identity_hash(signature: &[u8; 64], data_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + data_bytes.len());
    buf.extend_from_slice(signature);
    buf.extend_from_slice(data_bytes);
    crate::hash::sha256(&buf)
}

/// Parses one CRDS value from the front of `bytes`, returning
/// the value and bytes consumed. Subset variants delegate to
/// `canonical_net`; remaining variants parse here; Vote first
/// has its index bound checked, then rejects explicitly as
/// unsupported. Unknown discriminants reject as unknown.
pub fn parse_any_crds_value_prefix(bytes: &[u8]) -> Result<(AnyCrdsValue, usize)> {
    if bytes.len() < 68 {
        return Err(GossipCrdsError::Truncated {
            needed: 68,
            available: bytes.len(),
        });
    }
    let discriminant = u32::from_le_bytes(bytes[64..68].try_into().expect("4"));
    match discriminant {
        0 | 2 | 3 | 4 | 8 | 10 | 11 => {
            let (value, consumed) = parse_crds_value_prefix(bytes)?;
            let identity_hash = crds_identity_hash(&value.signature, &bytes[64..consumed]);
            Ok((
                AnyCrdsValue {
                    signature: value.signature,
                    data: AnyCrdsData::Subset(value.data),
                    identity_hash,
                },
                consumed,
            ))
        }
        1 => {
            // Framing first: an out-of-range index is an index
            // error, not an unsupported-variant error.
            let _header = parse_crds_value_header(bytes)?;
            Err(GossipCrdsError::UnsupportedCrdsVariant {
                discriminant: 1,
                reason: VOTE_REJECT_REASON,
            })
        }
        5 | 6 | 7 | 9 | 12 | 13 => {
            let mut reader = Reader::new(bytes);
            let signature = reader.array64()?;
            let data = parse_remaining_data(&mut reader)?;
            let consumed = reader.pos;
            let identity_hash = crds_identity_hash(&signature, &bytes[64..consumed]);
            Ok((
                AnyCrdsValue {
                    signature,
                    data: AnyCrdsData::Remaining(data),
                    identity_hash,
                },
                consumed,
            ))
        }
        other => Err(GossipCrdsError::UnknownCrdsVariant(other)),
    }
}

/// Parses exactly one CRDS value; trailing bytes reject.
pub fn parse_any_crds_value(bytes: &[u8]) -> Result<AnyCrdsValue> {
    let (value, consumed) = parse_any_crds_value_prefix(bytes)?;
    if consumed != bytes.len() {
        return Err(GossipCrdsError::TrailingBytes(bytes.len() - consumed));
    }
    Ok(value)
}

/// Verifies a parsed value's signature under its owner pubkey
/// over the exact `CrdsData` bytes. `bytes` must be the exact
/// value encoding the value was parsed from.
pub fn verify_any_crds_value_signature(bytes: &[u8], value: &AnyCrdsValue) -> Result<()> {
    if bytes.len() < 68 || bytes[..64] != value.signature {
        return Err(GossipCrdsError::Sanitize("bytes do not match parsed value"));
    }
    // Reparse exact bytes; fabricated parsed struct rejected.
    if parse_any_crds_value(bytes).as_ref() != Ok(value) {
        return Err(GossipCrdsError::Sanitize("bytes do not match parsed value"));
    }
    if crate::auth::verify_signature(&value.data.pubkey(), &value.signature, &bytes[64..]) {
        Ok(())
    } else {
        Err(GossipCrdsError::SignatureInvalid)
    }
}

// ---------------------------------------------------------------------
// DuplicateShred chunk assembly (bounded model)
// ---------------------------------------------------------------------

/// Outcome of feeding one chunk to [`DuplicateShredAssembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// Stored; `have` of `need` chunks present.
    Stored { have: usize, need: usize },
    /// Same index, same bytes: no state change.
    Duplicate,
    /// All chunks present; concatenated proof bytes returned
    /// and the pending entry removed. Verifying the proof
    /// itself needs shred parsing and the leader schedule,
    /// which are out of scope here.
    Complete(Vec<u8>),
    /// Same index with different bytes, or a different
    /// `num_chunks` for the same `(from, slot)`: the pending
    /// entry is dropped, never merged.
    Conflict,
    /// `num_chunks` above the handler-policy cap.
    RejectedTooManyChunks,
    /// Pending-entry cap reached; nothing stored.
    RejectedPendingCap,
}

struct PendingChunks {
    num_chunks: u8,
    chunks: BTreeMap<u8, Vec<u8>>,
    bytes: usize,
    wallclock: u64,
    shred_type: u8,
    unused: u32,
}
/// Hard caps for duplicate-shred assembly.
/// the chunk cap is the wire payload cap a parsed chunk can
/// actually carry, and a total pending-bytes cap bounds the
/// product of the per-chunk/per-pending caps.
pub const HARD_MAX_DUP_CHUNKS: u8 = 16;
pub const HARD_MAX_DUP_PENDING: usize = 1_024;
pub const HARD_MAX_DUP_CHUNK_BYTES: usize = DUPLICATE_SHRED_MAX_PAYLOAD_BYTES;
pub const HARD_MAX_DUP_PENDING_BYTES: usize = 1_048_576;

/// Bounded duplicate-shred chunk assembly. The default
/// `max_chunks` of 3 mirrors the duplicate-shred handler
/// policy (`MAX_NUM_CHUNKS`) seen in source snippets; it is
/// handler policy, not CRDS sanitize, and is configurable.
pub struct DuplicateShredAssembler {
    max_chunks: u8,
    max_pending: usize,
    pending: BTreeMap<([u8; 32], u64), PendingChunks>,
    pending_bytes: usize,
}

impl DuplicateShredAssembler {
    pub fn new(max_chunks: u8, max_pending: usize) -> Self {
        Self {
            max_chunks: max_chunks.min(HARD_MAX_DUP_CHUNKS),
            max_pending: max_pending.min(HARD_MAX_DUP_PENDING),
            pending: BTreeMap::new(),
            pending_bytes: 0,
        }
    }
    /// Drop assemblies older than `max_age_ms` by wallclock.
    pub fn purge_expired(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let before = self.pending.len();
        let mut freed = 0usize;
        self.pending.retain(|_, p| {
            let keep = now_ms.saturating_sub(p.wallclock) <= max_age_ms;
            if !keep {
                freed = freed.saturating_add(p.bytes);
            }
            keep
        });
        self.pending_bytes = self.pending_bytes.saturating_sub(freed);
        before - self.pending.len()
    }
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    /// Total chunk bytes currently held, bounded by
    /// [`HARD_MAX_DUP_PENDING_BYTES`].
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }
    fn drop_pending(&mut self, key: &([u8; 32], u64)) -> Option<PendingChunks> {
        let removed = self.pending.remove(key)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(removed.bytes);
        Some(removed)
    }
    pub fn add(&mut self, value: &DuplicateShredValue) -> ChunkOutcome {
        // Mirror the wire sanitize a parsed value
        // already passed, so a directly constructed value
        // cannot park an assembly that never expires
        // (wallclock/slot at the sanitize bound), carries a
        // non-shred type byte, or completes to an empty proof.
        if value.num_chunks == 0
            || value.chunk_index >= value.num_chunks
            || value.chunk.is_empty()
            || value.chunk.len() > HARD_MAX_DUP_CHUNK_BYTES
            || value.num_chunks > self.max_chunks
            || (value.shred_type != 165 && value.shred_type != 90)
            || value.wallclock >= CRDS_MAX_WALLCLOCK
            || value.slot >= CRDS_MAX_WALLCLOCK
        {
            return ChunkOutcome::RejectedTooManyChunks;
        }
        let key = (value.from, value.slot);
        let existed = self.pending.contains_key(&key);
        if !existed && self.pending.len() >= self.max_pending {
            return ChunkOutcome::RejectedPendingCap;
        }
        let entry = self.pending.entry(key).or_insert_with(|| PendingChunks {
            num_chunks: value.num_chunks,
            chunks: BTreeMap::new(),
            bytes: 0,
            wallclock: value.wallclock,
            shred_type: value.shred_type,
            unused: value.unused,
        });
        // Chunks from a different proof identity conflict
        // rather than merging.
        if entry.num_chunks != value.num_chunks
            || entry.wallclock != value.wallclock
            || entry.shred_type != value.shred_type
            || entry.unused != value.unused
        {
            self.drop_pending(&key);
            return ChunkOutcome::Conflict;
        }
        match entry.chunks.get(&value.chunk_index) {
            Some(existing) if *existing == value.chunk => return ChunkOutcome::Duplicate,
            Some(_) => {
                self.drop_pending(&key);
                return ChunkOutcome::Conflict;
            }
            None => {}
        }
        if self.pending_bytes.saturating_add(value.chunk.len()) > HARD_MAX_DUP_PENDING_BYTES {
            // Do not leave a newly created empty assembly
            // occupying a pending slot on a byte-cap rejection.
            if !existed {
                self.drop_pending(&key);
            }
            return ChunkOutcome::RejectedPendingCap;
        }
        entry.bytes = entry.bytes.saturating_add(value.chunk.len());
        self.pending_bytes = self.pending_bytes.saturating_add(value.chunk.len());
        entry.chunks.insert(value.chunk_index, value.chunk.clone());
        let have = entry.chunks.len();
        let need = usize::from(entry.num_chunks);
        if have == need {
            let entry = self.drop_pending(&key).expect("just inserted");
            let mut proof = Vec::new();
            for i in 0..entry.num_chunks {
                proof.extend_from_slice(&entry.chunks[&i]);
            }
            ChunkOutcome::Complete(proof)
        } else {
            ChunkOutcome::Stored { have, need }
        }
    }
}

// ---------------------------------------------------------------------
// PullRequest filter grammar
// ---------------------------------------------------------------------

/// Parsed `CrdsFilter { filter: Bloom<Hash>, mask, mask_bits }`.
/// The Bloom filter answers "which identity hashes does the
/// requester already have?"; the mask partitions the hash
/// space so each pull request covers one slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCrdsFilter {
    pub keys: Vec<u64>,
    pub blocks: Vec<u64>,
    pub bit_len: u64,
    pub num_bits_set: u64,
    pub mask: u64,
    pub mask_bits: u32,
}

/// First 8 bytes of an identity hash as `u64` LE
/// (`hash_as_u64`).
pub fn hash_as_u64(hash: &[u8; 32]) -> u64 {
    u64::from_le_bytes(hash[..8].try_into().expect("8"))
}

/// Bloom position for one key seed: FNV-1a seeded with the
/// key, over the hash bytes, modulo the bit length. This is
/// the pinned non-cryptographic membership hash, not custom
/// crypto. `bit_len` must be nonzero (parse enforces it);
/// zero returns 0 rather than dividing by zero.
pub fn bloom_position(key: u64, hash: &[u8; 32], bit_len: u64) -> u64 {
    if bit_len == 0 {
        return 0;
    }
    let mut state = key;
    for byte in hash {
        state = (state ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    state % bit_len
}

impl ParsedCrdsFilter {
    /// Mask partition test (`test_mask`): true when the hash
    /// belongs to the slice this filter covers. `mask_bits`
    /// is parse-capped at 64; at 64 the pinned formula
    /// degenerates (`checked_shr` fails, ones become all-ones,
    /// so only mask `!0` matches, and then everything does).
    /// Mirrored exactly rather than "fixed".
    pub fn partition_matches(&self, hash: &[u8; 32]) -> bool {
        let ones = (!0u64).checked_shr(self.mask_bits).unwrap_or(!0u64);
        (hash_as_u64(hash) | ones) == self.mask
    }
    /// Bloom membership only, ignoring the mask partition.
    /// Empty keys or empty bits contain nothing here; the
    /// canonical `contains` would vacuously return true for
    /// empty keys, which is exactly the poisoning shape this
    /// model refuses (parse also rejects both).
    pub fn bloom_contains(&self, hash: &[u8; 32]) -> bool {
        // Parse caps keys/bit_len; a directly
        // constructed filter beyond those caps contains
        // nothing here rather than making every membership
        // check cost keys.len() hashes. Returning false can
        // only cause a resend, never a suppression.
        if self.keys.is_empty()
            || self.keys.len() > MAX_FILTER_KEYS
            || self.bit_len == 0
            || self.bit_len > MAX_FILTER_BIT_LEN
        {
            return false;
        }
        self.keys.iter().all(|key| {
            let pos = bloom_position(*key, hash, self.bit_len);
            let Some(block) = self.blocks.get((pos / 64) as usize) else {
                return false;
            };
            let block = *block;
            block & (1u64 << (pos % 64)) != 0
        })
    }
    /// "Requester already has this value": inside the covered
    /// partition *and* Bloom-present. Out-of-partition values
    /// are never suppressed by this filter; pull-response
    /// selection partitions first, then tests Bloom absence.
    pub fn suppresses(&self, hash: &[u8; 32]) -> bool {
        self.partition_matches(hash) && self.bloom_contains(hash)
    }
}

/// Parses one `CrdsFilter` from the front of `bytes`.
///
/// Canonical sanitize (Bloom bits non-empty) plus labelled
/// local strictness: key count cap, bit-length cap,
/// `mask_bits <= 64`, non-empty keys, `num_bits_set` equal to
/// the actual popcount within `bit_len`, and zero padding
/// bits above `bit_len`. The strictness checks reject
/// filters no canonical construction produces; they are
/// receiver policy, not claimed canonical law.
pub fn parse_crds_filter_prefix(bytes: &[u8]) -> Result<(ParsedCrdsFilter, usize)> {
    let mut reader = Reader::new(bytes);
    let key_count = reader.count(8)?;
    if key_count == 0 {
        return Err(GossipCrdsError::BoundExceeded("bloom filter with no keys"));
    }
    if key_count > MAX_FILTER_KEYS {
        return Err(GossipCrdsError::BoundExceeded(
            "bloom filter key count exceeds local cap",
        ));
    }
    let mut keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        keys.push(reader.u64_le()?);
    }
    let (blocks, bit_len) = read_bitvec_u64(&mut reader)?;
    if bit_len == 0 {
        return Err(GossipCrdsError::Sanitize("bloom filter bits empty"));
    }
    if bit_len > MAX_FILTER_BIT_LEN {
        return Err(GossipCrdsError::BoundExceeded(
            "bloom filter bit length exceeds local cap",
        ));
    }
    // No canonical construction emits blocks
    // beyond the bit length, and none emits fewer either:
    // a short block vector would make membership depend on
    // which positions happen to be backed. Exactly the
    // blocks the bit length implies, or reject.
    if blocks.len() as u64 != bit_len.div_ceil(64) {
        return Err(GossipCrdsError::BoundExceeded(
            "bloom blocks do not match bit length capacity",
        ));
    }
    let num_bits_set = reader.u64_le()?;
    let mask = reader.u64_le()?;
    let mask_bits = reader.u32_le()?;
    if mask_bits > 64 {
        return Err(GossipCrdsError::BoundExceeded("mask_bits above 64"));
    }
    // Popcount within bit_len must match num_bits_set, and
    // padding bits above bit_len must be zero (local
    // strictness; canonical sanitize checks neither).
    let mut popcount: u64 = 0;
    for (i, block) in blocks.iter().enumerate() {
        let block_start = i as u64 * 64;
        if block_start + 64 <= bit_len {
            popcount += u64::from(block.count_ones());
        } else if block_start < bit_len {
            let valid = bit_len - block_start;
            let valid_mask = if valid == 64 { !0 } else { (1u64 << valid) - 1 };
            if block & !valid_mask != 0 {
                return Err(GossipCrdsError::BoundExceeded(
                    "bloom padding bits above bit_len are set",
                ));
            }
            popcount += u64::from((block & valid_mask).count_ones());
        } else if *block != 0 {
            return Err(GossipCrdsError::BoundExceeded(
                "bloom blocks above bit_len are set",
            ));
        }
    }
    if popcount != num_bits_set {
        return Err(GossipCrdsError::BoundExceeded(
            "bloom num_bits_set does not match popcount",
        ));
    }
    Ok((
        ParsedCrdsFilter {
            keys,
            blocks,
            bit_len,
            num_bits_set,
            mask,
            mask_bits,
        },
        reader.pos,
    ))
}

/// Parsed PullRequest datagram: filter plus the caller's own
/// contact-info value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPullRequest {
    pub filter: ParsedCrdsFilter,
    pub caller: AnyCrdsValue,
}

/// Parses a whole PullRequest datagram (discriminant 0):
/// filter, then one caller CRDS value consuming the datagram
/// exactly. The caller must be LegacyContactInfo (0) or
/// ContactInfo (11) per protocol sanitize. Signature and
/// freshness are separate checks
/// ([`verify_any_crds_value_signature`], [`pull_caller_fresh`])
/// so callers can order them against their own quotas.
pub fn parse_pull_request(datagram: &[u8]) -> Result<ParsedPullRequest> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::OversizedDatagram(datagram.len()));
    }
    if datagram.len() < 4 {
        return Err(GossipCrdsError::Truncated {
            needed: 4,
            available: datagram.len(),
        });
    }
    let kind = u32::from_le_bytes(datagram[..4].try_into().expect("4"));
    if kind != 0 {
        return Err(GossipCrdsError::WrongMessageKind {
            expected: 0,
            got: kind,
        });
    }
    let (filter, consumed) = parse_crds_filter_prefix(&datagram[4..])?;
    let caller = parse_any_crds_value(&datagram[4 + consumed..])?;
    match caller.data.discriminant() {
        0 | 11 => Ok(ParsedPullRequest { filter, caller }),
        other => Err(GossipCrdsError::CallerNotContactInfo(other)),
    }
}

/// Caller wallclock window for answering a pull request:
/// `now - timeout <= wallclock < now + timeout` (the pinned
/// range is end-exclusive), saturating at both ends.
pub fn pull_caller_fresh(caller_wallclock: u64, now_ms: u64, timeout_ms: u64) -> bool {
    let low = now_ms.saturating_sub(timeout_ms);
    let high = now_ms.saturating_add(timeout_ms);
    caller_wallclock >= low && caller_wallclock < high
}

/// Pull-response selection predicate for one candidate value:
/// inside the filter partition, not Bloom-present, and not
/// newer than `caller_wallclock + jitter_ms`. The pinned
/// code draws jitter from `0..timeout/4`; this model takes it
/// as an explicit parameter (no invented randomness) and
/// rejects out-of-range jitter. Any additional retain
/// predicate (shred version, stake, ...) stays with the
/// caller.
/// Bounds every filter must satisfy before it can
/// suppress selection work, whether parsed or directly
/// constructed: key/bit-length caps, mask bound, and
/// exactly the blocks the bit length implies.
pub fn validate_crds_filter(filter: &ParsedCrdsFilter) -> Result<()> {
    if filter.keys.is_empty()
        || filter.keys.len() > MAX_FILTER_KEYS
        || filter.bit_len == 0
        || filter.bit_len > MAX_FILTER_BIT_LEN
        || filter.mask_bits > 64
        || filter.blocks.len() as u64 != filter.bit_len.div_ceil(64)
    {
        return Err(GossipCrdsError::BoundExceeded(
            "pull filter outside local bounds",
        ));
    }
    Ok(())
}

pub fn pull_response_selected(
    filter: &ParsedCrdsFilter,
    identity_hash: &[u8; 32],
    value_wallclock: u64,
    caller_wallclock: u64,
    jitter_ms: u64,
    timeout_ms: u64,
) -> Result<bool> {
    // A directly constructed filter must
    // satisfy the same bounds parse enforces before it can
    // suppress selection work.
    validate_crds_filter(filter)?;
    // Jitter bound applies for every timeout (timeout<4 => 0).
    if jitter_ms > timeout_ms / 4 || (timeout_ms >= 4 && jitter_ms >= timeout_ms / 4) {
        return Err(GossipCrdsError::BoundExceeded(
            "pull jitter at or above timeout/4",
        ));
    }
    Ok(filter.partition_matches(identity_hash)
        && !filter.bloom_contains(identity_hash)
        && value_wallclock <= caller_wallclock.saturating_add(jitter_ms))
}

// ---------------------------------------------------------------------
// Prune semantics model
// ---------------------------------------------------------------------

/// Parsed PruneMessage: outer sender plus `PruneData`.
/// `from == pubkey` is enforced at parse (protocol sanitize);
/// destination, freshness, and signature are semantic checks
/// in [`PruneState::apply`] / [`verify_prune_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPruneMessage {
    pub from: [u8; 32],
    pub pubkey: [u8; 32],
    pub prunes: Vec<[u8; 32]>,
    pub signature: [u8; 64],
    pub destination: [u8; 32],
    pub wallclock: u64,
}

/// Parses a whole PruneMessage datagram (discriminant 3)
/// exactly: sender, prune pubkey, `u64` origin count (capped
/// at [`MAX_PRUNE_DATA_NODES`]), origins, signature,
/// destination, wallclock.
pub fn parse_prune_message(datagram: &[u8]) -> Result<ParsedPruneMessage> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::OversizedDatagram(datagram.len()));
    }
    if datagram.len() < 4 {
        return Err(GossipCrdsError::Truncated {
            needed: 4,
            available: datagram.len(),
        });
    }
    let kind = u32::from_le_bytes(datagram[..4].try_into().expect("4"));
    if kind != 3 {
        return Err(GossipCrdsError::WrongMessageKind {
            expected: 3,
            got: kind,
        });
    }
    let mut reader = Reader::new(&datagram[4..]);
    let from = reader.array32()?;
    let pubkey = reader.array32()?;
    if from != pubkey {
        return Err(GossipCrdsError::Sanitize(
            "prune outer sender differs from prune pubkey",
        ));
    }
    let count = reader.count(32)?;
    if count > MAX_PRUNE_DATA_NODES {
        return Err(GossipCrdsError::Sanitize(
            "prune origin count above MAX_PRUNE_DATA_NODES",
        ));
    }
    let mut prunes = Vec::with_capacity(count);
    for _ in 0..count {
        prunes.push(reader.array32()?);
    }
    let signature = reader.array64()?;
    let destination = reader.array32()?;
    let wallclock = reader.u64_le()?;
    sanitize_wallclock(wallclock)?;
    if reader.remaining() != 0 {
        return Err(GossipCrdsError::TrailingBytes(reader.remaining()));
    }
    Ok(ParsedPruneMessage {
        from,
        pubkey,
        prunes,
        signature,
        destination,
        wallclock,
    })
}

/// Prune signable bytes. Without prefix: bincode of
/// `{pubkey, prunes, destination, wallclock}`. With prefix:
/// the same struct preceded by the length-prefixed
/// [`PRUNE_DATA_PREFIX`] byte string. Canonical `verify`
/// accepts either form.
pub fn prune_signable_bytes(prune: &ParsedPruneMessage, with_prefix: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_prefix {
        out.extend_from_slice(&(PRUNE_DATA_PREFIX.len() as u64).to_le_bytes());
        out.extend_from_slice(PRUNE_DATA_PREFIX);
    }
    out.extend_from_slice(&prune.pubkey);
    out.extend_from_slice(&(prune.prunes.len() as u64).to_le_bytes());
    for origin in &prune.prunes {
        out.extend_from_slice(origin);
    }
    out.extend_from_slice(&prune.destination);
    out.extend_from_slice(&prune.wallclock.to_le_bytes());
    out
}

/// Verifies the prune signature under `prune.pubkey`, accepting
/// either signable form exactly as canonical `verify` does.
/// The framing invariants parse enforces are checked
/// here too, before any signature work, so a directly
/// constructed message cannot bypass them through
/// [`PruneState::apply`]: outer sender equals the prune
/// pubkey, origin count fits [`MAX_PRUNE_DATA_NODES`], and the
/// wallclock sanitizes.
pub fn verify_prune_signature(prune: &ParsedPruneMessage) -> bool {
    if prune.from != prune.pubkey
        || prune.pubkey == [0u8; 32]
        || prune.prunes.len() > MAX_PRUNE_DATA_NODES
        || prune.wallclock >= CRDS_MAX_WALLCLOCK
    {
        return false;
    }
    crate::auth::verify_signature(
        &prune.pubkey,
        &prune.signature,
        &prune_signable_bytes(prune, false),
    ) || crate::auth::verify_signature(
        &prune.pubkey,
        &prune.signature,
        &prune_signable_bytes(prune, true),
    )
}

/// Exact wire encoding of one PruneMessage datagram
/// (discriminant 3), the inverse of [`parse_prune_message`].
/// Fail-closed: outer sender must equal the prune pubkey, the
/// origin count must fit [`MAX_PRUNE_DATA_NODES`], the
/// wallclock must sanitize, the datagram must fit the UDP
/// ceiling, and the signature must verify under either
/// signable form. The signature arrives pre-made by the host;
/// this module holds no key material and never signs.
pub fn encode_prune_datagram(prune: &ParsedPruneMessage) -> Result<Vec<u8>> {
    if prune.from != prune.pubkey {
        return Err(GossipCrdsError::Sanitize(
            "prune outer sender differs from prune pubkey",
        ));
    }
    if prune.prunes.len() > MAX_PRUNE_DATA_NODES {
        return Err(GossipCrdsError::Sanitize(
            "prune origin count above MAX_PRUNE_DATA_NODES",
        ));
    }
    sanitize_wallclock(prune.wallclock)?;
    let total = 180usize.saturating_add(prune.prunes.len().saturating_mul(32));
    if total > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::OversizedDatagram(total));
    }
    if !verify_prune_signature(prune) {
        return Err(GossipCrdsError::SignatureInvalid);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&prune.from);
    out.extend_from_slice(&prune.pubkey);
    out.extend_from_slice(&(prune.prunes.len() as u64).to_le_bytes());
    for origin in &prune.prunes {
        out.extend_from_slice(origin);
    }
    out.extend_from_slice(&prune.signature);
    out.extend_from_slice(&prune.destination);
    out.extend_from_slice(&prune.wallclock.to_le_bytes());
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Outcome of applying one prune message to [`PruneState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneApplyOutcome {
    /// Recorded; this many origins are now suppressed for the
    /// peer (after dedup and own-origin exemption).
    Applied { origins_recorded: usize },
    /// `now > wallclock + timeout`: too old to act on.
    Expired,
    /// Wallclock further in the future than the timeout.
    /// Labelled local anti-poisoning bound: the pinned code
    /// checks expiry only, so a future-dated prune would
    /// otherwise suppress for longer than the timeout.
    FutureDated,
    /// Prune was addressed to a different node.
    WrongDestination,
    /// Signature verifies under neither signable form.
    SignatureInvalid,
    /// Per-peer or total-peer quota would be exceeded; nothing
    /// was recorded (atomic rejection).
    QuotaExceeded,
}

/// Prune suppression state: `(peer, origin) -> expiry_ms`.
/// A recorded prune means "do not push `origin`'s values to
/// `peer` until expiry". Quotas are local policy.
/// Hard cap on total prune suppressions held at once.
/// The per-peer and peer-count caps alone multiply to a far
/// larger product than any receiver should hold.
pub const HARD_MAX_PRUNE_ENTRIES: usize = 262_144;
/// Exact-replay digests retained per prune peer. One
/// digest per peer (the previous shape) let alternating
/// prunes A/B/A/B miss the cache every time and force two
/// Ed25519 verifications per replay; a small per-peer set
/// closes that without unbounded state.
pub const MAX_PRUNE_REPLAYS_PER_PEER: usize = 8;
/// Hard cap on total prune replay digests held.
pub const HARD_MAX_PRUNE_REPLAY_ENTRIES: usize = 65_536;
/// Prune signature verifications one peer may force per
/// prune-timeout window. 32 messages x 32 origins already
/// exceeds the default 256-origin suppression quota, so this
/// bounds verify CPU without narrowing legitimate prunes.
pub const MAX_PRUNE_VERIFIES_PER_WINDOW: usize = 32;

pub struct PruneState {
    own_pubkey: [u8; 32],
    timeout_ms: u64,
    max_origins_per_peer: usize,
    max_peers: usize,
    entries: BTreeMap<([u8; 32], [u8; 32]), u64>,
    /// (expiry, peer, origin) index so purging costs
    /// O(expired log n), not a full scan on every apply.
    expiries: BTreeSet<(u64, [u8; 32], [u8; 32])>,
    /// Peer -> live suppression count, so quota
    /// checks are O(log peers), not a full entry scan.
    peer_counts: BTreeMap<[u8; 32], usize>,
    /// Exact-replay cache: digest of signature+signable bytes
    /// -> (peer, expiry, origins recorded). An exact replay of
    /// an already-applied prune returns the recorded outcome
    /// without re-verifying Ed25519 and without extending
    /// expiry. Multi-entry per peer (bounded by
    /// [`MAX_PRUNE_REPLAYS_PER_PEER`] and
    /// [`HARD_MAX_PRUNE_REPLAY_ENTRIES`]) so alternating
    /// prunes cannot bypass it; entries are dropped by
    /// [`PruneState::purge_expired`] once expiry passes.
    replay_cache: BTreeMap<[u8; 32], ([u8; 32], u64, usize)>,
    replay_expiries: BTreeSet<(u64, [u8; 32])>,
    replay_counts: BTreeMap<[u8; 32], usize>,
    /// Peer -> (window_start_ms, verifications charged).
    /// Bounded by `max_peers`; a new peer beyond that bound is
    /// quota-rejected before any verification work.
    verify_windows: BTreeMap<[u8; 32], (u64, usize)>,
    /// Earliest verify-window start retained. Lets a
    /// new transport identity at the peer cap prove no
    /// window can have expired yet in O(1) instead of
    /// rescanning every window per Sybil identity; the
    /// scan, when it runs, recomputes this exactly.
    verify_window_earliest_ms: Option<u64>,
}

impl PruneState {
    /// Default limits: canonical 500 ms timeout, 256 origins
    /// per peer, 1,024 peers (local policy values).
    pub fn new(own_pubkey: [u8; 32]) -> Self {
        Self::with_limits(own_pubkey, PRUNE_TIMEOUT_MS, 256, 1_024)
    }
    pub fn with_limits(
        own_pubkey: [u8; 32],
        timeout_ms: u64,
        max_origins_per_peer: usize,
        max_peers: usize,
    ) -> Self {
        Self {
            own_pubkey,
            // Hard caps; zero/unbounded must not disable policy.
            timeout_ms: timeout_ms.clamp(1, 60_000),
            max_origins_per_peer: max_origins_per_peer.clamp(1, 4_096),
            max_peers: max_peers.clamp(1, 65_536),
            entries: BTreeMap::new(),
            expiries: BTreeSet::new(),
            peer_counts: BTreeMap::new(),
            replay_cache: BTreeMap::new(),
            replay_expiries: BTreeSet::new(),
            replay_counts: BTreeMap::new(),
            verify_windows: BTreeMap::new(),
            verify_window_earliest_ms: None,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Legacy entry with no transport identity: verification
    /// quota charges one shared bucket, never the claimed
    /// prune pubkey (a forger claiming a victim's
    /// pubkey must not burn the victim's verify budget and
    /// block the victim's real prune). Prefer
    /// [`Self::apply_from`] on any real socket path, where
    /// each transport peer gets its own budget.
    pub fn apply(&mut self, prune: &ParsedPruneMessage, now_ms: u64) -> PruneApplyOutcome {
        self.apply_from([0u8; 32], prune, now_ms)
    }

    /// Applies one parsed prune received from transport peer
    /// `transport_peer`. Order: destination, freshness,
    /// framing (cheap checks before Ed25519),
    /// exact-replay cache, verification quota charged to
    /// `transport_peer` (not the unauthenticated claimed
    /// pubkey), signature, quotas, record.
    /// The node's own origin is never suppressed. Duplicate
    /// origins collapse. Expiry is `wallclock + timeout`;
    /// `now == expiry` is still fresh, matching the pinned
    /// `now > wallclock + timeout` expiry test. Suppression
    /// itself is still keyed by the signature-verified prune
    /// pubkey; only the pre-verification work budget is
    /// transport-attributed.
    pub fn apply_from(
        &mut self,
        transport_peer: [u8; 32],
        prune: &ParsedPruneMessage,
        now_ms: u64,
    ) -> PruneApplyOutcome {
        if prune.destination != self.own_pubkey {
            return PruneApplyOutcome::WrongDestination;
        }
        if now_ms > prune.wallclock.saturating_add(self.timeout_ms) {
            return PruneApplyOutcome::Expired;
        }
        if prune.wallclock > now_ms.saturating_add(self.timeout_ms) {
            return PruneApplyOutcome::FutureDated;
        }
        // Framing bounds before any hashing/verify
        // work, so an oversized directly constructed prune is
        // cheap to reject (verify_prune_signature rechecks).
        if prune.from != prune.pubkey
            || prune.pubkey == [0u8; 32]
            || prune.prunes.len() > MAX_PRUNE_DATA_NODES
            || prune.wallclock >= CRDS_MAX_WALLCLOCK
        {
            return PruneApplyOutcome::SignatureInvalid;
        }
        // Exact replay: same peer, same signature and
        // signable bytes, still inside the recorded expiry.
        // The first application verified the signature and
        // recorded the suppressions; a replay changes nothing
        // and must not extend expiry.
        let digest = {
            let mut buf = Vec::with_capacity(64 + 32 + 8 + prune.prunes.len() * 32 + 40);
            buf.extend_from_slice(&prune.signature);
            buf.extend_from_slice(&prune_signable_bytes(prune, false));
            crate::hash::sha256(&buf)
        };
        if let Some((peer, expiry, recorded)) = self.replay_cache.get(&digest)
            && *peer == prune.pubkey
            && now_ms <= *expiry
        {
            return PruneApplyOutcome::Applied {
                origins_recorded: *recorded,
            };
        }
        // Charge verification work to the
        // transport peer before Ed25519, never to the claimed
        // prune pubkey: that field is unauthenticated until
        // the signature verifies, so charging it let a forger
        // burn a victim's budget with garbage prunes claiming
        // the victim and block the victim's real prune for the
        // window (repeatable). The peer-count bound keeps
        // Sybil transport identities from growing this map (a
        // new identity beyond it is rejected unverified,
        // fail-closed).
        if self.charge_prune_verify(transport_peer, now_ms).is_err() {
            return PruneApplyOutcome::QuotaExceeded;
        }
        if !verify_prune_signature(prune) {
            return PruneApplyOutcome::SignatureInvalid;
        }
        // Expire from receipt, not future wallclock.
        let expiry = prune.wallclock.min(now_ms).saturating_add(self.timeout_ms);
        self.purge_expired(now_ms);
        let peer = prune.pubkey;
        let origins: BTreeSet<[u8; 32]> = prune
            .prunes
            .iter()
            .copied()
            .filter(|origin| *origin != self.own_pubkey)
            .collect();
        let existing_for_peer = self.peer_counts.get(&peer).copied().unwrap_or(0);
        let new_for_peer = origins
            .iter()
            .filter(|origin| !self.entries.contains_key(&(peer, **origin)))
            .count();
        if existing_for_peer + new_for_peer > self.max_origins_per_peer
            || self.entries.len() + new_for_peer > HARD_MAX_PRUNE_ENTRIES
        {
            return PruneApplyOutcome::QuotaExceeded;
        }
        if existing_for_peer == 0 && !origins.is_empty() && self.peer_counts.len() >= self.max_peers
        {
            return PruneApplyOutcome::QuotaExceeded;
        }
        let recorded = origins.len();
        for origin in origins {
            // Expiry per (peer, origin) is monotonic.
            // Re-applying an older prune must not shorten a
            // suppression a newer prune already recorded.
            match self.entries.get(&(peer, origin)) {
                Some(old_expiry) if *old_expiry >= expiry => {}
                Some(old_expiry) => {
                    let old_expiry = *old_expiry;
                    self.expiries.remove(&(old_expiry, peer, origin));
                    self.entries.insert((peer, origin), expiry);
                    self.expiries.insert((expiry, peer, origin));
                }
                None => {
                    *self.peer_counts.entry(peer).or_insert(0) += 1;
                    self.entries.insert((peer, origin), expiry);
                    self.expiries.insert((expiry, peer, origin));
                }
            }
        }
        self.record_prune_replay(peer, digest, expiry, recorded);
        PruneApplyOutcome::Applied {
            origins_recorded: recorded,
        }
    }
    /// One verification charge against `peer`'s window
    /// (window length = prune timeout). Clock rollback keeps
    /// the existing window and count: it never resets early.
    fn charge_prune_verify(&mut self, peer: [u8; 32], now_ms: u64) -> std::result::Result<(), ()> {
        if !self.verify_windows.contains_key(&peer) {
            // Drop expired windows before applying the peer cap
            // so a live peer is not rejected for stale Sybils.
            // Only scan when the earliest retained window
            // could actually have expired; otherwise every new
            // Sybil transport identity at cap forced an
            // O(max_peers) scan before its quota rejection.
            if self.verify_windows.len() >= self.max_peers
                && self
                    .verify_window_earliest_ms
                    .is_some_and(|earliest| now_ms >= earliest.saturating_add(self.timeout_ms))
            {
                let timeout = self.timeout_ms;
                self.verify_windows
                    .retain(|_, (start, _)| now_ms < start.saturating_add(timeout));
                self.verify_window_earliest_ms =
                    self.verify_windows.values().map(|(start, _)| *start).min();
            }
            if self.verify_windows.len() >= self.max_peers {
                return Err(());
            }
            self.verify_windows.insert(peer, (now_ms, 0));
            self.verify_window_earliest_ms = Some(
                self.verify_window_earliest_ms
                    .map_or(now_ms, |earliest| earliest.min(now_ms)),
            );
        }
        let window = self.verify_windows.get_mut(&peer).ok_or(())?;
        if now_ms >= window.0.saturating_add(self.timeout_ms) {
            *window = (now_ms, 0);
        }
        if window.1 >= MAX_PRUNE_VERIFIES_PER_WINDOW {
            return Err(());
        }
        window.1 += 1;
        Ok(())
    }
    fn record_prune_replay(
        &mut self,
        peer: [u8; 32],
        digest: [u8; 32],
        expiry: u64,
        recorded: usize,
    ) {
        if let Some((old_peer, old_expiry, _)) = self.replay_cache.remove(&digest) {
            self.replay_expiries.remove(&(old_expiry, digest));
            if let Some(count) = self.replay_counts.get_mut(&old_peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.replay_counts.remove(&old_peer);
                }
            }
        }
        let per_peer = self.replay_counts.get(&peer).copied().unwrap_or(0);
        if per_peer >= MAX_PRUNE_REPLAYS_PER_PEER
            || self.replay_cache.len() >= HARD_MAX_PRUNE_REPLAY_ENTRIES
        {
            // Cache full: the prune itself was applied; only
            // the replay shortcut is skipped, never the
            // suppression. A later replay re-verifies under
            // the rate cap above.
            return;
        }
        self.replay_cache.insert(digest, (peer, expiry, recorded));
        self.replay_expiries.insert((expiry, digest));
        *self.replay_counts.entry(peer).or_insert(0) += 1;
    }
    /// Replay digests currently retained (bounded; observability).
    pub fn replay_cache_len(&self) -> usize {
        self.replay_cache.len()
    }
    /// True when pushing `origin`'s values to `peer` is
    /// currently suppressed. Own origin is never suppressed.
    pub fn is_suppressed(&self, peer: &[u8; 32], origin: &[u8; 32], now_ms: u64) -> bool {
        if *origin == self.own_pubkey {
            return false;
        }
        match self.entries.get(&(*peer, *origin)) {
            Some(expiry) => now_ms <= *expiry,
            None => false,
        }
    }
    /// Push decision including the NodeInstance force-push
    /// exception: a peer's own NodeInstance value is pushed to
    /// that peer regardless of prunes (`should_force_push`).
    pub fn should_push(
        &self,
        peer: &[u8; 32],
        origin: &[u8; 32],
        is_node_instance_for_peer: bool,
        now_ms: u64,
    ) -> bool {
        if is_node_instance_for_peer && origin == peer {
            return true;
        }
        !self.is_suppressed(peer, origin, now_ms)
    }
    /// Removes expired suppressions; returns how many.
    /// Expiry-ordered, so cost is proportional to
    /// what actually expired. Expired replay-cache entries
    /// are dropped too, so a prune replayed after a purge
    /// that removed its suppressions is verified and
    /// recorded afresh rather than answered from cache.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        while let Some(&(expiry, peer, origin)) = self.expiries.iter().next() {
            if now_ms <= expiry {
                break;
            }
            self.expiries.remove(&(expiry, peer, origin));
            if self.entries.get(&(peer, origin)) == Some(&expiry) {
                self.entries.remove(&(peer, origin));
                removed += 1;
                if let Some(count) = self.peer_counts.get_mut(&peer) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.peer_counts.remove(&peer);
                    }
                }
            }
        }
        while let Some(&(expiry, digest)) = self.replay_expiries.iter().next() {
            if now_ms <= expiry {
                break;
            }
            self.replay_expiries.remove(&(expiry, digest));
            if let Some((peer, cached_expiry, _)) = self.replay_cache.get(&digest).copied()
                && cached_expiry == expiry
            {
                self.replay_cache.remove(&digest);
                if let Some(count) = self.replay_counts.get_mut(&peer) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.replay_counts.remove(&peer);
                    }
                }
            }
        }
        removed
    }
}

// ---------------------------------------------------------------------
// Merge / override rules
// ---------------------------------------------------------------------

/// Which pinned merge profile to apply. The profiles differ
/// only in the NodeInstance special case: present in the
/// 2.2-era `crds.rs`, absent in 3.1.1 (NodeInstance is
/// deprecated). Default is the 2.2 profile, matching the
/// grammar era this tree decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeProfile {
    #[default]
    Agave22,
    Agave31,
}

/// The fields the merge rule compares. Built from a parsed
/// value via [`AnyCrdsValue::merge_candidate`], or directly in
/// tests and simulations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeCandidate {
    pub label: CrdsLabel,
    pub wallclock: u64,
    pub identity_hash: [u8; 32],
    /// ContactInfo outset; `Some` only for ContactInfo.
    pub outset: Option<u64>,
    /// NodeInstance `(timestamp, token)`; `Some` only for
    /// NodeInstance.
    pub node_instance: Option<(u64, u64)>,
}

/// True when `new` replaces `old`. Labels must match; unlike
/// the pinned code, which asserts, a label mismatch returns
/// false here (fail-closed, no panic on adversarial input).
///
/// Order: ContactInfo `(outset, wallclock)` lexicographic
/// when both are ContactInfo for the same owner and the
/// tuples differ; then (2.2 profile only) NodeInstance
/// timestamp/token when tokens differ and owners match; then
/// larger wallclock; then larger identity hash. Equal hash
/// never overrides: it is a duplicate.
pub fn overrides(new: &MergeCandidate, old: &MergeCandidate, profile: MergeProfile) -> bool {
    if new.label != old.label {
        return false;
    }
    if let (Some(new_outset), Some(old_outset)) = (new.outset, old.outset) {
        let new_tuple = (new_outset, new.wallclock);
        let old_tuple = (old_outset, old.wallclock);
        if new_tuple != old_tuple {
            return new_tuple > old_tuple;
        }
    }
    if profile == MergeProfile::Agave22
        && let (Some((new_ts, new_token)), Some((old_ts, old_token))) =
            (new.node_instance, old.node_instance)
        && new_token != old_token
    {
        return match new_ts.cmp(&old_ts) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => old_token < new_token,
        };
    }
    match new.wallclock.cmp(&old.wallclock) {
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => old.identity_hash < new.identity_hash,
    }
}

// ---------------------------------------------------------------------
// CRDS table model with anti-poisoning bounds
// ---------------------------------------------------------------------

/// Hard cap on equivocation evidence records held.
/// Records are keyed by (label, merge tuple); when full, new
/// keys are counted as dropped rather than evicting older
/// evidence an operator may not have read yet.
pub const HARD_MAX_EQUIVOCATION_EVIDENCE: usize = 4_096;
/// Hard cap on evidence records for one owner. One
/// signed conflict already proves equivocation; without a
/// per-owner cap a single owner varying wallclock tuples
/// could fill all [`HARD_MAX_EQUIVOCATION_EVIDENCE`] slots
/// and crowd out evidence about every other owner.
pub const MAX_EQUIVOCATION_EVIDENCE_PER_OWNER: usize = 64;
/// Hard byte budget for the exact signed encodings
/// retained inside evidence records. Admission may accept
/// values up to [`HARD_MAX_VALUE_BYTES`], so a record-count
/// cap alone is not a memory bound once bytes are retained.
pub const HARD_MAX_EQUIVOCATION_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;

/// Proof that one owner signed two different values for
/// the same label with the same original merge tuple
/// (wallclock, ContactInfo outset, NodeInstance timestamp).
/// The merge rule still picks the larger identity hash
/// deterministically; this record keeps the losing hash and
/// the conflict itself visible instead of silently forgotten.
/// Hashes are stored sorted, so evidence is identical
/// whichever value arrived first. Both exact signed
/// encodings are retained with the hashes, so the record is
/// independently re-verifiable after the table entry is
/// displaced or purged ([`verify_equivocation_evidence`]);
/// hashes alone are not attributable proof. Retention is
/// bounded by [`HARD_MAX_EQUIVOCATION_EVIDENCE_BYTES`] and
/// [`MAX_EQUIVOCATION_EVIDENCE_PER_OWNER`]. This is local
/// evidence only: no slashing, stake, or peer penalty is
/// implied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub label: CrdsLabel,
    /// Original (unclamped) wallclock both values carry.
    pub wallclock: u64,
    pub outset: Option<u64>,
    pub node_instance_timestamp: Option<u64>,
    pub first_hash: [u8; 32],
    pub conflicting_hash: [u8; 32],
    /// Exact signed encoding whose identity hash is
    /// `first_hash` (the smaller hash).
    pub first_value: Vec<u8>,
    /// Exact signed encoding whose identity hash is
    /// `conflicting_hash` (the larger hash).
    pub conflicting_value: Vec<u8>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Times this exact conflict was observed (replays of the
    /// loser included, under peer quota).
    pub observations: u64,
}

/// Independently re-verify one evidence record from
/// its retained bytes alone: both encodings parse exactly,
/// both signatures verify under the label owner, labels and
/// original merge tuples match the record, identity hashes
/// match the stored sorted pair, and the two values differ.
/// Any tampering with bytes, hashes, label, or tuple fails.
/// This proves the owner signed both conflicting values; it
/// implies no slashing or penalty by itself.
pub fn verify_equivocation_evidence(evidence: &EquivocationEvidence) -> bool {
    if evidence.first_hash >= evidence.conflicting_hash
        || evidence.first_value == evidence.conflicting_value
    {
        return false;
    }
    let (Ok(first), Ok(conflicting)) = (
        parse_any_crds_value(&evidence.first_value),
        parse_any_crds_value(&evidence.conflicting_value),
    ) else {
        return false;
    };
    let tuple = |value: &AnyCrdsValue| {
        (
            value.data.wallclock(),
            value.data.outset(),
            value.data.node_instance().map(|(timestamp, _)| timestamp),
        )
    };
    first.identity_hash == evidence.first_hash
        && conflicting.identity_hash == evidence.conflicting_hash
        && first.data.label() == evidence.label
        && conflicting.data.label() == evidence.label
        && tuple(&first)
            == (
                evidence.wallclock,
                evidence.outset,
                evidence.node_instance_timestamp,
            )
        && tuple(&conflicting) == tuple(&first)
        && verify_any_crds_value_signature(&evidence.first_value, &first).is_ok()
        && verify_any_crds_value_signature(&evidence.conflicting_value, &conflicting).is_ok()
}

/// Receiver-policy configuration for [`CrdsTableModel`].
/// Every value here is local policy, not protocol law. The
/// defaults borrow pinned constants where a natural one
/// exists (15 s pull timeout as the age window, push/pull
/// payload cap as the value-size cap, 20 s failed-hash
/// retention, label-space size as the per-owner cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableConfig {
    pub max_entries: usize,
    pub max_entries_per_owner: usize,
    /// Admission attempts (post-signature, post-freshness) one
    /// peer may make per window.
    pub max_values_per_peer_window: usize,
    pub peer_window_ms: u64,
    /// Distinct owners one peer may introduce per window.
    pub max_distinct_owners_per_peer_window: usize,
    pub max_value_bytes: usize,
    /// Reject values older than this (`now - wallclock`).
    pub max_age_ms: u64,
    /// Reject values further than this in the future.
    pub max_future_ms: u64,
    pub failed_hash_capacity: usize,
    pub failed_hash_retention_ms: u64,
    /// Distinct peers with a live quota window at once (audit
    /// The peer id is caller-asserted, so without this
    /// bound Sybil peer ids grow the quota map without limit —
    /// the anti-poisoning structure becomes the memory DoS.
    /// Expired windows are purged amortised; a new peer beyond
    /// the cap is quota-rejected, never silently untracked.
    pub max_peer_windows: usize,
    pub profile: MergeProfile,
    /// Shred-version gate applied at admission to values that
    /// carry one, and at selection/peer-query time to owners.
    pub shred_version_gate: ShredVersionGate,
    /// Distinct owners with live entries at once. Bounds Sybil
    /// owner flooding of the table; replacements and new labels
    /// for known owners are unaffected. First-come Sybils can
    /// still occupy the cap (no stake weighting here), so this
    /// bounds memory, it does not prove eclipse resistance.
    pub max_distinct_owners: usize,
    /// Global byte budget for stored value bytes: the
    /// product of entry cap x value cap is not a memory bound.
    pub max_total_bytes: usize,
    /// Global cap on owner entries retained across all
    /// per-peer quota windows. The per-peer distinct-owner
    /// cap times the peer-window cap is not a memory bound
    /// (defaults multiplied to millions of retained owners,
    /// dwarfing the table caps); this bounds the product.
    /// A new owner beyond it is quota-rejected, never
    /// silently untracked; window expiry/reset frees entries.
    pub max_peer_window_owner_entries: usize,
}

/// Hard caps applied to [`TableConfig`] in
/// [`CrdsTableModel::new`]: caller config above
/// these is clamped, so no configuration reopens unbounded
/// admission work or memory. `peer_window_ms == 0` is treated
/// as the default window instead of silently disabling the
/// per-peer rate quota.
pub const HARD_MAX_TABLE_ENTRIES: usize = 1_048_576;
pub const HARD_MAX_VALUES_PER_PEER_WINDOW: usize = 65_536;
pub const HARD_MAX_DISTINCT_OWNERS_PER_PEER_WINDOW: usize = 16_384;
pub const HARD_MAX_VALUE_BYTES: usize = 65_536;
pub const HARD_MAX_FAILED_HASH_CAPACITY: usize = 65_536;
pub const HARD_MAX_PEER_WINDOWS: usize = 65_536;
pub const HARD_MAX_DISTINCT_OWNERS: usize = 65_536;
pub const HARD_MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap for [`TableConfig::max_peer_window_owner_entries`].
pub const HARD_MAX_PEER_WINDOW_OWNER_ENTRIES: usize = 262_144;
pub const HARD_MAX_AGE_MS: u64 = 300_000;
pub const HARD_MAX_FUTURE_MS: u64 = 60_000;
pub const HARD_MAX_PEER_WINDOW_MS: u64 = 3_600_000;
/// Default per-peer quota window when configured as zero.
pub const DEFAULT_PEER_WINDOW_MS: u64 = 60_000;

impl Default for TableConfig {
    fn default() -> Self {
        Self {
            max_entries: 65_536,
            max_entries_per_owner: MAX_LABELS_PER_OWNER,
            max_values_per_peer_window: 8_192,
            peer_window_ms: 60_000,
            max_distinct_owners_per_peer_window: 2_048,
            max_value_bytes: PUSH_PULL_MAX_PAYLOAD_BYTES,
            max_age_ms: PULL_CRDS_TIMEOUT_MS,
            max_future_ms: PULL_CRDS_TIMEOUT_MS,
            failed_hash_capacity: 8_192,
            failed_hash_retention_ms: FAILED_INSERTS_RETENTION_MS,
            max_peer_windows: 4_096,
            profile: MergeProfile::Agave22,
            shred_version_gate: ShredVersionGate::Disabled,
            max_distinct_owners: 8_192,
            max_total_bytes: 16 * 1024 * 1024,
            max_peer_window_owner_entries: HARD_MAX_PEER_WINDOW_OWNER_ENTRIES,
        }
    }
}

/// Outcome of one admission attempt. Parse failures (unknown
/// or unsupported variant, sanitize, truncation) return as
/// [`GossipCrdsError`] instead; everything that parsed gets
/// an explicit outcome here. Nothing is silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Inserted,
    Replaced,
    /// Same label, same identity hash: table unchanged.
    Duplicate,
    /// Same label, loses the merge rule: table unchanged, the
    /// losing hash is retained for pull-filter construction.
    Outdated,
    RejectedStale,
    RejectedFuture,
    RejectedQuota(&'static str),
    RejectedSignature,
    RejectedOversizedValue,
    /// Value carries a shred version the configured gate
    /// rejects (see [`ShredVersionGate`]).
    RejectedShredVersion {
        expected: u16,
        got: u16,
    },
}

/// Counters for admission outcomes, for observability and
/// tests. Rejected counts every `Rejected*` outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TableStats {
    pub inserted: u64,
    pub replaced: u64,
    pub duplicate: u64,
    pub outdated: u64,
    pub rejected: u64,
}

/// One stored table entry: merge fields, exact value bytes,
/// and local metadata (insert time, ordinal, source peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableEntry {
    pub candidate: MergeCandidate,
    pub value_bytes: Vec<u8>,
    pub inserted_at_ms: u64,
    pub ordinal: u64,
    pub source_peer: Option<[u8; 32]>,
    /// Shred version parsed once at admission.
    /// Selection/peer queries read this instead of
    /// reparsing stored bytes on every requester-triggered
    /// selection (a small pull request previously forced a
    /// reparse of every gated entry).
    pub cached_shred_version: Option<u16>,
    /// Normalized contact-info view parsed once at
    /// admission (`None` for non-contact values), for the
    /// same reason as `cached_shred_version`.
    pub cached_contact_view: Option<ContactInfoView>,
}

struct PeerWindow {
    window_start_ms: u64,
    count: usize,
    /// Signature verifications charged before verify,
    /// separate from the admission count so garbage cannot
    /// burn a peer's admission quota but verification work
    /// itself is rate-bounded per peer.
    verify_count: usize,
    owners: BTreeSet<[u8; 32]>,
}

/// CRDS table model: label-keyed entries, pinned merge rule,
/// and local anti-poisoning bounds (per-peer quotas,
/// stale/future rejection, size caps, bounded failed-hash
/// retention). Quota exhaustion rejects the new admission; it
/// never evicts an existing entry to make room.
///
/// Simplification, stated plainly: canonical pull-response
/// handling inserts some expired-but-upserting values
/// silently when the owner already has a ContactInfo. This
/// model instead applies its configured age window uniformly
/// and reports `RejectedStale`; the window is policy the
/// caller can widen. Likewise, stake-weighted timeouts are a
/// caller policy input (choose `max_age_ms`), not modelled
/// internally.
pub struct CrdsTableModel {
    config: TableConfig,
    entries: BTreeMap<CrdsLabel, TableEntry>,
    /// Owner -> live entry count, maintained on insert/purge so
    /// per-owner admission checks are O(log owners), not a full
    /// table scan per admission (filling the table
    /// was O(n^2)).
    owner_counts: BTreeMap<[u8; 32], usize>,
    /// Lower bound on stored candidate wallclocks.
    /// Lets `purge_stale_entries` prove nothing is stale in
    /// O(1) instead of scanning the whole table on every
    /// admission that hits a cap. Recomputed exactly after
    /// any scan that does run.
    min_candidate_wallclock: Option<u64>,
    total_bytes: usize,
    next_ordinal: u64,
    purged: VecDeque<([u8; 32], u64)>,
    /// Retained failed hash -> recorded-at, mirroring
    /// `purged` for O(log n) replay lookup and dedup. Without
    /// it, replaying one losing hash re-verified Ed25519,
    /// re-charged admission, and appended a duplicate queue
    /// entry each time, evicting other retained hashes.
    purged_index: BTreeMap<[u8; 32], u64>,
    /// Bounded equivocation evidence by
    /// (label, wallclock, outset, node-instance timestamp).
    equivocations: BTreeMap<(CrdsLabel, u64, Option<u64>, Option<u64>), EquivocationEvidence>,
    /// Owner -> retained evidence record count, for
    /// the per-owner cap without scanning all records.
    equivocation_owner_counts: BTreeMap<[u8; 32], usize>,
    /// Total retained evidence value bytes.
    equivocation_bytes: usize,
    equivocation_observations: u64,
    equivocation_dropped: u64,
    peer_windows: BTreeMap<[u8; 32], PeerWindow>,
    /// Total owner entries across all peer windows,
    /// bounded by `max_peer_window_owner_entries`.
    peer_window_owner_entries: usize,
    /// (window_start_ms, peer) in creation/reset order, for
    /// amortised expiry of peer windows: each entry is popped
    /// once, stale entries (window since reset) are skipped.
    peer_window_expiry: VecDeque<(u64, [u8; 32])>,
    stats: TableStats,
    /// Rotating selection start offset so values late
    /// in identity-hash order are not starved by the byte
    /// budget on every pull/push selection.
    selection_cursor: std::cell::Cell<usize>,
}

#[allow(dead_code)]
impl CrdsTableModel {
    pub fn new(mut config: TableConfig) -> Self {
        // Audit clamp caller config to hard caps; a zero
        // peer window must not silently disable the rate quota.
        config.max_entries = config.max_entries.min(HARD_MAX_TABLE_ENTRIES);
        config.max_entries_per_owner = config.max_entries_per_owner.min(MAX_LABELS_PER_OWNER);
        config.max_values_per_peer_window = config
            .max_values_per_peer_window
            .min(HARD_MAX_VALUES_PER_PEER_WINDOW);
        config.max_distinct_owners_per_peer_window = config
            .max_distinct_owners_per_peer_window
            .min(HARD_MAX_DISTINCT_OWNERS_PER_PEER_WINDOW);
        config.max_value_bytes = config.max_value_bytes.min(HARD_MAX_VALUE_BYTES);
        config.failed_hash_capacity = config
            .failed_hash_capacity
            .min(HARD_MAX_FAILED_HASH_CAPACITY);
        config.max_peer_windows = config.max_peer_windows.min(HARD_MAX_PEER_WINDOWS);
        config.max_distinct_owners = config.max_distinct_owners.min(HARD_MAX_DISTINCT_OWNERS);
        if config.peer_window_ms == 0 {
            config.peer_window_ms = DEFAULT_PEER_WINDOW_MS;
        }
        // Sane floors and caps on time windows; zero or
        // u64::MAX must not disable freshness/quota policy.
        config.max_entries = config.max_entries.max(1);
        config.max_entries_per_owner = config.max_entries_per_owner.max(1);
        config.max_values_per_peer_window = config.max_values_per_peer_window.max(1);
        config.max_distinct_owners_per_peer_window =
            config.max_distinct_owners_per_peer_window.max(1);
        config.max_value_bytes = config.max_value_bytes.max(1);
        config.max_distinct_owners = config.max_distinct_owners.max(1);
        config.max_peer_windows = config.max_peer_windows.max(1);
        config.max_total_bytes = config.max_total_bytes.clamp(1, HARD_MAX_TABLE_BYTES);
        config.max_peer_window_owner_entries = config
            .max_peer_window_owner_entries
            .clamp(1, HARD_MAX_PEER_WINDOW_OWNER_ENTRIES);
        config.max_age_ms = config.max_age_ms.clamp(1, HARD_MAX_AGE_MS);
        config.max_future_ms = config.max_future_ms.min(HARD_MAX_FUTURE_MS);
        config.peer_window_ms = config.peer_window_ms.min(HARD_MAX_PEER_WINDOW_MS);
        config.failed_hash_retention_ms = config.failed_hash_retention_ms.min(HARD_MAX_AGE_MS);
        Self {
            config,
            entries: BTreeMap::new(),
            owner_counts: BTreeMap::new(),
            min_candidate_wallclock: None,
            total_bytes: 0,
            next_ordinal: 0,
            purged: VecDeque::new(),
            purged_index: BTreeMap::new(),
            equivocations: BTreeMap::new(),
            equivocation_owner_counts: BTreeMap::new(),
            equivocation_bytes: 0,
            equivocation_observations: 0,
            equivocation_dropped: 0,
            peer_windows: BTreeMap::new(),
            peer_window_owner_entries: 0,
            peer_window_expiry: VecDeque::new(),
            stats: TableStats::default(),
            selection_cursor: std::cell::Cell::new(0),
        }
    }
    /// Effective (clamped) configuration.
    pub fn config(&self) -> &TableConfig {
        &self.config
    }
    /// Peers with a live quota window right now (bounded by
    /// `max_peer_windows`).
    pub fn peer_window_count(&self) -> usize {
        self.peer_windows.len()
    }
    /// Owner entries retained across all peer quota
    /// windows, bounded by
    /// `TableConfig::max_peer_window_owner_entries`.
    pub fn peer_window_owner_entries(&self) -> usize {
        self.peer_window_owner_entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Stored value bytes, bounded by `max_total_bytes`.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, label: &CrdsLabel) -> Option<&TableEntry> {
        self.entries.get(label)
    }
    pub fn stats(&self) -> TableStats {
        self.stats
    }
    /// Live entries for one owner, O(log owners) via the
    /// maintained index (was a full table scan called
    /// on every new-label admission).
    pub fn entries_for_owner(&self, owner: &[u8; 32]) -> usize {
        self.owner_counts.get(owner).copied().unwrap_or(0)
    }
    /// Identity hashes of displaced and losing values still
    /// inside the retention window, for building pull filters
    /// that tell senders not to resend them.
    pub fn retained_failed_hashes(&self, now_ms: u64) -> Vec<[u8; 32]> {
        self.purged_index
            .iter()
            .filter(|(_, at)| now_ms.saturating_sub(**at) <= self.config.failed_hash_retention_ms)
            .map(|(hash, _)| *hash)
            .collect()
    }
    /// True when `hash` is a retained losing/displaced hash
    /// still inside its retention window at `now_ms`.
    fn failed_hash_retained(&self, hash: &[u8; 32], now_ms: u64) -> bool {
        self.purged_index
            .get(hash)
            .is_some_and(|at| now_ms.saturating_sub(*at) <= self.config.failed_hash_retention_ms)
    }
    fn record_failed_hash(&mut self, hash: [u8; 32], now_ms: u64) {
        if self.config.failed_hash_capacity == 0 {
            return;
        }
        // An already-retained hash neither refreshes its
        // retention nor evicts another hash; replay floods of
        // one loser cannot flush the pull-filter memory.
        if self.failed_hash_retained(&hash, now_ms) {
            return;
        }
        while self.purged.len() >= self.config.failed_hash_capacity {
            match self.purged.pop_front() {
                Some((old_hash, old_at)) => {
                    if self.purged_index.get(&old_hash) == Some(&old_at) {
                        self.purged_index.remove(&old_hash);
                    }
                }
                None => break,
            }
        }
        self.purged.push_back((hash, now_ms));
        self.purged_index.insert(hash, now_ms);
    }
    /// All retained equivocation evidence, deterministic
    /// (label, merge-tuple) order. Bounded by
    /// [`HARD_MAX_EQUIVOCATION_EVIDENCE`].
    pub fn equivocation_evidence(&self) -> Vec<EquivocationEvidence> {
        self.equivocations.values().cloned().collect()
    }
    /// Retained evidence value bytes, bounded by
    /// [`HARD_MAX_EQUIVOCATION_EVIDENCE_BYTES`].
    pub fn equivocation_evidence_bytes(&self) -> usize {
        self.equivocation_bytes
    }
    pub fn equivocation_count(&self) -> usize {
        self.equivocations.len()
    }
    /// Total conflict observations, including replays of a
    /// recorded loser and conflicts dropped at the cap.
    pub fn equivocation_observations(&self) -> u64 {
        self.equivocation_observations
    }
    /// Conflicts not recorded because the evidence cap was full.
    pub fn equivocation_dropped(&self) -> u64 {
        self.equivocation_dropped
    }
    pub fn has_equivocation(&self, owner: &[u8; 32]) -> bool {
        // Maintained per-owner count (evidence is never
        // evicted, so count > 0 is exact), not a scan of
        // every evidence key per selection candidate.
        self.equivocation_owner_counts
            .get(owner)
            .is_some_and(|count| *count > 0)
    }
    /// Record a conflict if `incoming` and the stored entry
    /// are different signature-valid values for one label
    /// with the same original merge tuple. Original fields
    /// are compared, not receipt-clamped candidate fields, so
    /// two distinct future wallclocks clamped to the same
    /// receipt time are not false equivocation.
    fn note_equivocation(
        &mut self,
        incoming: &AnyCrdsValue,
        incoming_bytes: &[u8],
        existing: &TableEntry,
        now_ms: u64,
    ) {
        if incoming.identity_hash == existing.candidate.identity_hash
            || incoming.data.label() != existing.candidate.label
        {
            return;
        }
        // Cheap gate: when the stored candidate wallclock is
        // below its receipt time it was not clamped, so it is
        // the original wallclock and an equal-tuple conflict
        // must carry exactly it — regardless of the current
        // clock, which may have rolled back before that
        // wallclock (clamping the incoming wallclock
        // to `now_ms` here skipped genuine conflicts after a
        // rollback). Only a clamped stored entry (candidate ==
        // receipt) needs re-parsing to recover its original.
        let incoming_wallclock = incoming.data.wallclock();
        if incoming_wallclock != existing.candidate.wallclock
            && existing.candidate.wallclock < existing.inserted_at_ms
        {
            return;
        }
        let Ok(stored) = parse_any_crds_value(&existing.value_bytes) else {
            return;
        };
        let tuple = |value: &AnyCrdsValue| {
            (
                value.data.wallclock(),
                value.data.outset(),
                value.data.node_instance().map(|(timestamp, _)| timestamp),
            )
        };
        if tuple(incoming) != tuple(&stored) {
            return;
        }
        let (wallclock, outset, node_instance_timestamp) = tuple(incoming);
        // Sort hashes and their exact signed encodings
        // together, so the retained pair is identical and
        // re-verifiable whichever value arrived first.
        let (first_hash, conflicting_hash, first_value, conflicting_value) =
            if incoming.identity_hash < existing.candidate.identity_hash {
                (
                    incoming.identity_hash,
                    existing.candidate.identity_hash,
                    incoming_bytes,
                    existing.value_bytes.as_slice(),
                )
            } else {
                (
                    existing.candidate.identity_hash,
                    incoming.identity_hash,
                    existing.value_bytes.as_slice(),
                    incoming_bytes,
                )
            };
        self.equivocation_observations = self.equivocation_observations.saturating_add(1);
        let key = (
            existing.candidate.label,
            wallclock,
            outset,
            node_instance_timestamp,
        );
        match self.equivocations.get_mut(&key) {
            Some(evidence)
                if evidence.first_hash == first_hash
                    && evidence.conflicting_hash == conflicting_hash =>
            {
                evidence.last_seen_ms = evidence.last_seen_ms.max(now_ms);
                evidence.observations = evidence.observations.saturating_add(1);
            }
            Some(_) => {
                // A third distinct hash at the same tuple: the
                // first recorded pair stays as evidence; count
                // the extra conflict as dropped, never silently
                // overwrite the original pair.
                self.equivocation_dropped = self.equivocation_dropped.saturating_add(1);
            }
            None => {
                // Record cap, per-owner cap, and byte
                // budget all fail closed as counted drops;
                // older evidence is never evicted to make room.
                let owner = existing.candidate.label.pubkey();
                let owner_count = self
                    .equivocation_owner_counts
                    .get(&owner)
                    .copied()
                    .unwrap_or(0);
                let record_bytes = first_value.len().saturating_add(conflicting_value.len());
                if self.equivocations.len() >= HARD_MAX_EQUIVOCATION_EVIDENCE
                    || owner_count >= MAX_EQUIVOCATION_EVIDENCE_PER_OWNER
                    || self.equivocation_bytes.saturating_add(record_bytes)
                        > HARD_MAX_EQUIVOCATION_EVIDENCE_BYTES
                {
                    self.equivocation_dropped = self.equivocation_dropped.saturating_add(1);
                    return;
                }
                self.equivocation_bytes = self.equivocation_bytes.saturating_add(record_bytes);
                *self.equivocation_owner_counts.entry(owner).or_insert(0) += 1;
                self.equivocations.insert(
                    key,
                    EquivocationEvidence {
                        label: existing.candidate.label,
                        wallclock,
                        outset,
                        node_instance_timestamp,
                        first_hash,
                        conflicting_hash,
                        first_value: first_value.to_vec(),
                        conflicting_value: conflicting_value.to_vec(),
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        observations: 1,
                    },
                );
            }
        }
    }
    /// [`Self::note_equivocation`] against the currently
    /// stored entry for the incoming label, if any. Clones the
    /// stored bytes only when the cheap gate passes.
    fn note_equivocation_against_stored(
        &mut self,
        incoming: &AnyCrdsValue,
        incoming_bytes: &[u8],
        now_ms: u64,
    ) {
        let label = incoming.data.label();
        let stored = match self.entries.get(&label) {
            Some(entry)
                if entry.candidate.identity_hash != incoming.identity_hash
                    && (incoming.data.wallclock() == entry.candidate.wallclock
                        || entry.candidate.wallclock >= entry.inserted_at_ms) =>
            {
                entry.clone()
            }
            _ => return,
        };
        self.note_equivocation(incoming, incoming_bytes, &stored, now_ms);
    }
    /// Removes entries whose wallclock is older than the
    /// configured age window, retaining their hashes. Returns
    /// how many were removed.
    pub fn purge_stale_entries(&mut self, now_ms: u64) -> usize {
        self.purge_stale_entries_except(now_ms, None)
    }

    /// [`Self::purge_stale_entries`] sparing one label.
    /// Admission calls this before a cap rejection (entry,
    /// byte, distinct-owner, per-owner, replacement byte cap)
    /// so stale entries — including stale Sybil owners filling
    /// the distinct-owner cap — are evicted before a fresh
    /// value is turned away. Fresh entries are never evicted
    /// to make room: a table full of fresh first-come Sybils
    /// still rejects newcomers, which is exactly why no
    /// eclipse resistance is claimed without stake weighting.
    /// The spared label is the entry being replaced, whose
    /// bytes the replacement accounting already subtracts.
    fn purge_stale_entries_except(&mut self, now_ms: u64, spare: Option<CrdsLabel>) -> usize {
        let max_age = self.config.max_age_ms;
        // If even the oldest candidate wallclock is
        // inside the age window, nothing can be stale; skip
        // the full scan (cap-hit admissions call this).
        if let Some(min_wallclock) = self.min_candidate_wallclock
            && now_ms <= min_wallclock.saturating_add(max_age)
        {
            return 0;
        }
        let stale: Vec<CrdsLabel> = self
            .entries
            .iter()
            .filter(|(label, e)| {
                Some(**label) != spare && now_ms.saturating_sub(e.candidate.wallclock) > max_age
            })
            .map(|(label, _)| *label)
            .collect();
        let removed = stale.len();
        for label in stale {
            if let Some(entry) = self.entries.remove(&label) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.value_bytes.len());
                let owner = label.pubkey();
                if let Some(count) = self.owner_counts.get_mut(&owner) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.owner_counts.remove(&owner);
                    }
                }
                self.record_failed_hash(entry.candidate.identity_hash, now_ms);
            }
        }
        self.min_candidate_wallclock = self
            .entries
            .values()
            .map(|entry| entry.candidate.wallclock)
            .min();
        removed
    }

    /// Admits one exact CRDS value encoding received from
    /// `peer` (`None` for locally originated values, which
    /// skip peer quotas but not signature/freshness checks).
    pub fn admit(
        &mut self,
        peer: Option<[u8; 32]>,
        value_bytes: &[u8],
        now_ms: u64,
    ) -> Result<AdmissionOutcome> {
        if value_bytes.len() > self.config.max_value_bytes {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return Ok(AdmissionOutcome::RejectedOversizedValue);
        }
        let value = parse_any_crds_value(value_bytes)?;
        Ok(self.admit_parsed(peer, &value, value_bytes, now_ms))
    }

    /// Explicit local-origin admission: skips peer quotas.
    /// Remote input must use `admit(Some(transport_peer), ..)` or
    /// `admit_gossip_message_from`; never route it here.
    pub fn admit_local(&mut self, value_bytes: &[u8], now_ms: u64) -> Result<AdmissionOutcome> {
        self.admit(None, value_bytes, now_ms)
    }

    /// Admission for an already-parsed value (batch path).
    /// `value_bytes` must be the exact encoding `value` was
    /// parsed from; signature verification enforces that.
    fn admit_parsed(
        &mut self,
        peer: Option<[u8; 32]>,
        value: &AnyCrdsValue,
        value_bytes: &[u8],
        now_ms: u64,
    ) -> AdmissionOutcome {
        if value_bytes.len() > self.config.max_value_bytes {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedOversizedValue;
        }
        // Charge a separate per-peer verification budget
        // before signature verification, so verification CPU is
        // rate-bounded; admission quota is still charged
        // only after verify/freshness, so garbage attributed to
        // a peer cannot burn its admission quota. (Transport
        // must still supply an authenticated peer identity; see
        // admit_gossip_message_from.)
        if let Some(peer) = peer
            && let Some(outcome) = self.charge_verify_quota(peer, now_ms)
        {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return outcome;
        }
        // Exact-replay dedup after peer verification quota:
        // byte-identical to the stored entry, whose signature
        // was verified at insertion, so Ed25519 is not
        // re-verified; peer quotas still apply first.
        if let Some(existing) = self.entries.get(&value.data.label())
            && existing.candidate.identity_hash == value.identity_hash
            && existing.value_bytes == value_bytes
        {
            self.stats.duplicate = self.stats.duplicate.saturating_add(1);
            return AdmissionOutcome::Duplicate;
        }
        // Replay of a retained losing/displaced hash.
        // The identity hash covers signature+data, so matching
        // a hash that was verified when first recorded proves
        // these exact bytes without re-verifying Ed25519.
        // Peer admission quota is still charged (replay spam
        // is work), the outcome is `Outdated` even if the
        // winner has since been purged or the value is now
        // stale (fail-closed; clock rollback cannot resurrect
        // a known loser), and the retained hash is not
        // refreshed or duplicated.
        if self.failed_hash_retained(&value.identity_hash, now_ms) {
            // Record evidence before peer quota, as on
            // the verified path below; quota exhaustion must
            // not hide a signed conflict. The retained hash
            // already proves these exact bytes were verified.
            self.note_equivocation_against_stored(value, value_bytes, now_ms);
            if let Some(peer) = peer
                && let Some(outcome) = self.charge_peer_quota(peer, value.data.pubkey(), now_ms)
            {
                self.stats.rejected = self.stats.rejected.saturating_add(1);
                return outcome;
            }
            self.stats.outdated = self.stats.outdated.saturating_add(1);
            return AdmissionOutcome::Outdated;
        }
        if verify_any_crds_value_signature(value_bytes, value).is_err() {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedSignature;
        }
        // The signature has passed, so a
        // same-tuple conflict with the stored entry is genuine
        // owner equivocation evidence. Record it before every
        // local admission-policy rejection below — freshness
        // (stale/future/merge-time), shred gate, and peer
        // quota: none of them may hide a signed conflict while
        // the stored half of the pair is still in the table.
        // The value itself is still rejected by those checks
        // exactly as before; only the evidence is kept.
        // Recording stays bounded by the evidence caps, and
        // verification work was already charged to the peer's
        // verify quota above.
        self.note_equivocation_against_stored(value, value_bytes, now_ms);
        let wallclock = value.data.wallclock();
        if now_ms.saturating_sub(wallclock) > self.config.max_age_ms && wallclock < now_ms {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedStale;
        }
        if wallclock.saturating_sub(now_ms) > self.config.max_future_ms && wallclock > now_ms {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedFuture;
        }
        // ContactInfo outset / NodeInstance timestamp
        // order merges ahead of wallclock, so bound them like
        // wallclock: a huge outset must not permanently win
        // every later legitimate update for the owner.
        let merge_time = value
            .data
            .outset()
            .or_else(|| value.data.node_instance().map(|(timestamp, _)| timestamp));
        if let Some(merge_time) = merge_time
            && merge_time > now_ms.saturating_add(self.config.max_future_ms)
        {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedFuture;
        }
        if let (Some(expected), Some(got)) = (
            self.config.shred_version_gate.expected(),
            value.data.shred_version(),
        ) && !self.config.shred_version_gate.allows(got)
        {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return AdmissionOutcome::RejectedShredVersion { expected, got };
        }
        if let Some(peer) = peer
            && let Some(outcome) = self.charge_peer_quota(peer, value.data.pubkey(), now_ms)
        {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return outcome;
        }
        let mut candidate = value.merge_candidate();
        // Future-dated values must not win merges
        // for the whole future window; order wallclock, outset,
        // and NodeInstance timestamp as of receipt time.
        candidate.wallclock = candidate.wallclock.min(now_ms);
        candidate.outset = candidate.outset.map(|outset| outset.min(now_ms));
        candidate.node_instance = candidate
            .node_instance
            .map(|(timestamp, token)| (timestamp.min(now_ms), token));
        let label = candidate.label;
        match self.entries.get(&label) {
            None => {
                // Reclaim stale entries before *any* cap
                // rejection, not only entry/byte caps. A stale
                // owner set filling the distinct-owner cap (or
                // stale labels filling the per-owner cap)
                // previously blocked fresh values until a
                // manual purge, even though every blocker was
                // already outside the age window.
                if self.entries.len() >= self.config.max_entries
                    || self.total_bytes.saturating_add(value_bytes.len())
                        > self.config.max_total_bytes
                    || (self.entries_for_owner(&label.pubkey()) == 0
                        && self.owner_counts.len() >= self.config.max_distinct_owners)
                    || self.entries_for_owner(&label.pubkey()) >= self.config.max_entries_per_owner
                {
                    self.purge_stale_entries(now_ms);
                }
                if self.total_bytes.saturating_add(value_bytes.len()) > self.config.max_total_bytes
                {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    return AdmissionOutcome::RejectedQuota("table byte cap");
                }
                if self.entries.len() >= self.config.max_entries {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    return AdmissionOutcome::RejectedQuota("table entry cap");
                }
                if self.entries_for_owner(&label.pubkey()) == 0
                    && self.owner_counts.len() >= self.config.max_distinct_owners
                {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    return AdmissionOutcome::RejectedQuota("distinct owner cap");
                }
                if self.entries_for_owner(&label.pubkey()) >= self.config.max_entries_per_owner {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    return AdmissionOutcome::RejectedQuota("per-owner entry cap");
                }
                let ordinal = self.next_ordinal;
                self.next_ordinal = self.next_ordinal.saturating_add(1);
                self.min_candidate_wallclock = Some(
                    self.min_candidate_wallclock
                        .map_or(candidate.wallclock, |min| min.min(candidate.wallclock)),
                );
                self.entries.insert(
                    label,
                    TableEntry {
                        candidate,
                        value_bytes: value_bytes.to_vec(),
                        inserted_at_ms: now_ms,
                        ordinal,
                        source_peer: peer,
                        cached_shred_version: value.data.shred_version(),
                        cached_contact_view: value.data.contact_info_view(),
                    },
                );
                self.total_bytes = self.total_bytes.saturating_add(value_bytes.len());
                *self.owner_counts.entry(label.pubkey()).or_insert(0) += 1;
                self.stats.inserted = self.stats.inserted.saturating_add(1);
                AdmissionOutcome::Inserted
            }
            Some(existing) => {
                if existing.candidate.identity_hash == candidate.identity_hash {
                    self.stats.duplicate = self.stats.duplicate.saturating_add(1);
                    return AdmissionOutcome::Duplicate;
                }
                if overrides(&candidate, &existing.candidate, self.config.profile) {
                    let displaced = existing.candidate.identity_hash;
                    let displaced_len = existing.value_bytes.len();
                    // A winning replacement that only
                    // exceeds the byte cap because of stale
                    // third-party entries evicts those first
                    // (sparing the entry being replaced).
                    if self
                        .total_bytes
                        .saturating_sub(displaced_len)
                        .saturating_add(value_bytes.len())
                        > self.config.max_total_bytes
                    {
                        self.purge_stale_entries_except(now_ms, Some(label));
                        if self
                            .total_bytes
                            .saturating_sub(displaced_len)
                            .saturating_add(value_bytes.len())
                            > self.config.max_total_bytes
                        {
                            self.stats.rejected = self.stats.rejected.saturating_add(1);
                            return AdmissionOutcome::RejectedQuota("table byte cap");
                        }
                    }
                    let ordinal = self.next_ordinal;
                    self.next_ordinal = self.next_ordinal.saturating_add(1);
                    self.min_candidate_wallclock = Some(
                        self.min_candidate_wallclock
                            .map_or(candidate.wallclock, |min| min.min(candidate.wallclock)),
                    );
                    self.entries.insert(
                        label,
                        TableEntry {
                            candidate,
                            value_bytes: value_bytes.to_vec(),
                            inserted_at_ms: now_ms,
                            ordinal,
                            source_peer: peer,
                            cached_shred_version: value.data.shred_version(),
                            cached_contact_view: value.data.contact_info_view(),
                        },
                    );
                    self.total_bytes = self
                        .total_bytes
                        .saturating_sub(displaced_len)
                        .saturating_add(value_bytes.len());
                    self.record_failed_hash(displaced, now_ms);
                    self.stats.replaced = self.stats.replaced.saturating_add(1);
                    AdmissionOutcome::Replaced
                } else {
                    self.record_failed_hash(candidate.identity_hash, now_ms);
                    self.stats.outdated = self.stats.outdated.saturating_add(1);
                    AdmissionOutcome::Outdated
                }
            }
        }
    }

    /// Charges one signature verification against the
    /// peer's separate verification budget (same window and
    /// per-window cap as admissions).
    fn charge_verify_quota(&mut self, peer: [u8; 32], now_ms: u64) -> Option<AdmissionOutcome> {
        // Ensure/reset the window through the admission path's
        // bookkeeping by charging with a sentinel owner is not
        // possible; duplicate the ensure step via a zero-owner
        // probe is avoided by sharing `ensure_peer_window`.
        if let Some(outcome) = self.ensure_peer_window(peer, now_ms) {
            return Some(outcome);
        }
        let window = self.peer_windows.get_mut(&peer)?;
        if window.verify_count >= self.config.max_values_per_peer_window {
            return Some(AdmissionOutcome::RejectedQuota(
                "per-peer verification rate cap",
            ));
        }
        window.verify_count += 1;
        None
    }

    /// Charges one admission attempt against the peer's window.
    /// Returns a quota outcome when the attempt must reject.
    /// The attempt is counted even when it later loses the
    /// merge: the bound is on work a peer can cause.
    fn ensure_peer_window(&mut self, peer: [u8; 32], now_ms: u64) -> Option<AdmissionOutcome> {
        let window_ms = self.config.peer_window_ms;
        // The expiry queue is ordered by insertion,
        // so a non-monotonic caller clock can strand stale
        // reset entries behind an unexpired front entry and
        // grow the queue without bound while the window map
        // stays capped. Rebuild it from live windows once it
        // exceeds twice the peer cap; each rebuild leaves at
        // most one entry per peer, so cost is amortised.
        if self.peer_window_expiry.len() > self.config.max_peer_windows.saturating_mul(2).max(64) {
            let windows = &self.peer_windows;
            self.peer_window_expiry.retain(|(start, queued_peer)| {
                windows
                    .get(queued_peer)
                    .is_some_and(|w| w.window_start_ms == *start)
            });
            // A peer may still appear once per retained reset
            // only if starts differ; live windows have one
            // start each, so duplicates collapse by peer here.
            let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
            self.peer_window_expiry
                .retain(|(_, queued_peer)| seen.insert(*queued_peer));
        }
        // Audit purge expired windows on every charge
        // (amortised: each queue entry is popped once, the front
        // check is O(1)), then bound distinct peer windows: a
        // new peer beyond the cap is quota-rejected instead of
        // growing the map.
        while let Some(&(window_start, queued_peer)) = self.peer_window_expiry.front() {
            if now_ms < window_start.saturating_add(window_ms) {
                break;
            }
            self.peer_window_expiry.pop_front();
            let expired = self
                .peer_windows
                .get(&queued_peer)
                .is_some_and(|w| w.window_start_ms == window_start);
            if expired && let Some(window) = self.peer_windows.remove(&queued_peer) {
                self.peer_window_owner_entries = self
                    .peer_window_owner_entries
                    .saturating_sub(window.owners.len());
            }
        }
        if !self.peer_windows.contains_key(&peer) {
            if self.peer_windows.len() >= self.config.max_peer_windows {
                return Some(AdmissionOutcome::RejectedQuota("peer window cap"));
            }
            self.peer_windows.insert(
                peer,
                PeerWindow {
                    window_start_ms: now_ms,
                    count: 0,
                    verify_count: 0,
                    owners: BTreeSet::new(),
                },
            );
            self.peer_window_expiry.push_back((now_ms, peer));
        }
        let freed = {
            let window = self.peer_windows.get_mut(&peer)?;
            if now_ms >= window.window_start_ms.saturating_add(window_ms) {
                let freed = window.owners.len();
                window.window_start_ms = now_ms;
                window.count = 0;
                window.verify_count = 0;
                window.owners.clear();
                self.peer_window_expiry.push_back((now_ms, peer));
                freed
            } else {
                0
            }
        };
        self.peer_window_owner_entries = self.peer_window_owner_entries.saturating_sub(freed);
        None
    }

    fn charge_peer_quota(
        &mut self,
        peer: [u8; 32],
        owner: [u8; 32],
        now_ms: u64,
    ) -> Option<AdmissionOutcome> {
        if let Some(outcome) = self.ensure_peer_window(peer, now_ms) {
            return Some(outcome);
        }
        let window = self.peer_windows.get_mut(&peer)?;
        if window.count >= self.config.max_values_per_peer_window {
            return Some(AdmissionOutcome::RejectedQuota("per-peer value rate cap"));
        }
        if !window.owners.contains(&owner)
            && window.owners.len() >= self.config.max_distinct_owners_per_peer_window
        {
            return Some(AdmissionOutcome::RejectedQuota(
                "per-peer distinct-owner cap",
            ));
        }
        // Global product cap across all peer windows.
        let new_owner = !window.owners.contains(&owner);
        if new_owner && self.peer_window_owner_entries >= self.config.max_peer_window_owner_entries
        {
            return Some(AdmissionOutcome::RejectedQuota(
                "peer-window owner entry cap",
            ));
        }
        window.count += 1;
        if window.owners.insert(owner) {
            self.peer_window_owner_entries = self.peer_window_owner_entries.saturating_add(1);
        }
        None
    }
}

// ---------------------------------------------------------------------
// Push/pull values messages: batch framing, admission, selection
// ---------------------------------------------------------------------

/// Most values one push/pull datagram can frame: header is
/// 44 bytes (discriminant + sender + count) and a value is at
/// least 68 bytes (signature + discriminant).
pub const MAX_VALUES_PER_PUSH_PULL_DATAGRAM: usize = (MAX_UDP_DATAGRAM_BYTES - 44) / 68;
/// Hard cap on per-batch distinct-owner limits (local policy).
pub const HARD_MAX_BATCH_DISTINCT_OWNERS: usize = 1_024;
/// Hard cap on push-dedup tracker capacity (local policy).
pub const HARD_MAX_PUSH_DEDUP_HASHES: usize = 65_536;

/// The two gossip kinds that carry a sender plus CRDS values.
/// The sender is the relayer, not necessarily any value's
/// owner: canonical push/pull relays third-party values, so
/// admission charges quotas to the sender and verifies each
/// value under its own owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipValuesKind {
    PullResponse,
    PushMessage,
}

impl GossipValuesKind {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::PullResponse => 1,
            Self::PushMessage => 2,
        }
    }
}

/// One value inside a parsed push/pull datagram, with its
/// exact encoding (needed for signature verification and
/// table storage; re-encoding is never attempted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBatchValue {
    pub value: AnyCrdsValue,
    pub bytes: Vec<u8>,
}

/// Parsed PushMessage/PullResponse datagram over the full
/// decodable variant set (subset + remainder; Vote still
/// rejects explicitly and fails the whole datagram framing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGossipValuesAny {
    pub kind: GossipValuesKind,
    pub sender: [u8; 32],
    pub values: Vec<ParsedBatchValue>,
}

/// Parses a whole PullResponse (1) or PushMessage (2)
/// datagram exactly: discriminant, sender, `u64` count, then
/// that many CRDS values consuming the datagram. Any framing
/// or value-grammar failure rejects the whole datagram; no
/// value is silently skipped.
pub fn parse_gossip_values_message(datagram: &[u8]) -> Result<ParsedGossipValuesAny> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::OversizedDatagram(datagram.len()));
    }
    if datagram.len() < 44 {
        return Err(GossipCrdsError::Truncated {
            needed: 44,
            available: datagram.len(),
        });
    }
    let kind = match u32::from_le_bytes(datagram[..4].try_into().expect("4")) {
        1 => GossipValuesKind::PullResponse,
        2 => GossipValuesKind::PushMessage,
        other => return Err(GossipCrdsError::NotValuesMessage(other)),
    };
    let sender: [u8; 32] = datagram[4..36].try_into().expect("32");
    let count = u64::from_le_bytes(datagram[36..44].try_into().expect("8"));
    if count > ((datagram.len() - 44) / 68) as u64 {
        return Err(GossipCrdsError::Truncated {
            needed: usize::try_from(count.saturating_mul(68)).unwrap_or(usize::MAX),
            available: datagram.len() - 44,
        });
    }
    if count > MAX_VALUES_PER_PUSH_PULL_DATAGRAM as u64 {
        return Err(GossipCrdsError::BoundExceeded(
            "push/pull value count exceeds datagram cap",
        ));
    }
    let mut pos = 44usize;
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (value, consumed) = parse_any_crds_value_prefix(&datagram[pos..])?;
        values.push(ParsedBatchValue {
            value,
            bytes: datagram[pos..pos + consumed].to_vec(),
        });
        pos += consumed;
    }
    if pos != datagram.len() {
        return Err(GossipCrdsError::TrailingBytes(datagram.len() - pos));
    }
    Ok(ParsedGossipValuesAny {
        kind,
        sender,
        values,
    })
}

/// Parses a datagram that must be a PushMessage (2).
pub fn parse_push_message(datagram: &[u8]) -> Result<ParsedGossipValuesAny> {
    let parsed = parse_gossip_values_message(datagram)?;
    if parsed.kind != GossipValuesKind::PushMessage {
        return Err(GossipCrdsError::WrongMessageKind {
            expected: 2,
            got: parsed.kind.discriminant(),
        });
    }
    Ok(parsed)
}

/// Parses a datagram that must be a PullResponse (1).
pub fn parse_pull_response_message(datagram: &[u8]) -> Result<ParsedGossipValuesAny> {
    let parsed = parse_gossip_values_message(datagram)?;
    if parsed.kind != GossipValuesKind::PullResponse {
        return Err(GossipCrdsError::WrongMessageKind {
            expected: 1,
            got: parsed.kind.discriminant(),
        });
    }
    Ok(parsed)
}

/// Encodes one push/pull datagram from exact value encodings.
/// Every value must parse exactly and verify under its owner
/// (a relay must not amplify forged values it never
/// checked, matching the prune/pull-request encoders), the
/// count must fit the datagram cap, and the total must fit
/// the UDP ceiling; otherwise nothing is produced
/// (fail-closed, no truncation of a value to fit).
pub fn encode_gossip_values_message(
    kind: GossipValuesKind,
    sender: &[u8; 32],
    values: &[&[u8]],
) -> Result<Vec<u8>> {
    if *sender == [0u8; 32] {
        return Err(GossipCrdsError::Sanitize("zero push/pull sender identity"));
    }
    if values.len() > MAX_VALUES_PER_PUSH_PULL_DATAGRAM {
        return Err(GossipCrdsError::BoundExceeded(
            "push/pull value count exceeds datagram cap",
        ));
    }
    let total: usize = values.iter().map(|v| v.len()).sum();
    if 44usize.saturating_add(total) > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::BoundExceeded(
            "push/pull datagram exceeds UDP ceiling",
        ));
    }
    for value in values {
        let parsed = parse_any_crds_value(value)?;
        verify_any_crds_value_signature(value, &parsed)?;
    }
    let mut out = Vec::with_capacity(44 + total);
    out.extend_from_slice(&kind.discriminant().to_le_bytes());
    out.extend_from_slice(sender);
    out.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for value in values {
        out.extend_from_slice(value);
    }
    Ok(out)
}

/// Per-batch receiver-policy limits for
/// [`CrdsTableModel::admit_gossip_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    /// Distinct value owners one datagram may introduce.
    /// Tightening this below the wire cap bounds how much of
    /// the table one relayer can seed in a single datagram.
    pub max_distinct_owners: usize,
}

impl Default for BatchLimits {
    fn default() -> Self {
        Self {
            max_distinct_owners: MAX_VALUES_PER_PUSH_PULL_DATAGRAM,
        }
    }
}

/// Outcome for one value inside a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchOutcome {
    Admitted(AdmissionOutcome),
    /// Same identity hash already seen in this datagram:
    /// deduped before admission, so it charges no peer quota
    /// and cannot double-count merge work.
    DuplicateInBatch,
    /// Owner would exceed the per-batch distinct-owner cap;
    /// value not admitted.
    RejectedBatchOwnerCap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchValueOutcome {
    pub identity_hash: [u8; 32],
    pub label: CrdsLabel,
    pub outcome: BatchOutcome,
}

/// Report for one admitted push/pull datagram. Counts are
/// exact tallies of `outcomes`; `duplicate` includes both
/// in-batch dedup and table duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAdmissionReport {
    pub kind: GossipValuesKind,
    pub sender: [u8; 32],
    pub outcomes: Vec<BatchValueOutcome>,
    pub inserted: usize,
    pub replaced: usize,
    pub duplicate: usize,
    pub outdated: usize,
    pub rejected: usize,
}

/// Bounded identity-hash dedup tracker for push selection:
/// hashes already pushed to a peer, oldest evicted first.
/// Capacity is clamped to [`HARD_MAX_PUSH_DEDUP_HASHES`];
/// capacity 0 records nothing (dedup disabled, stated, not
/// silent). One tracker per peer is the caller's job; the
/// peer count itself must be bounded by the caller.
pub struct PushDedup {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    set: BTreeSet<[u8; 32]>,
}

impl PushDedup {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.min(HARD_MAX_PUSH_DEDUP_HASHES),
            order: VecDeque::new(),
            set: BTreeSet::new(),
        }
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.set.contains(hash)
    }
    /// Records a hash; returns true when newly recorded.
    pub fn record(&mut self, hash: [u8; 32]) -> bool {
        if self.capacity == 0 || self.set.contains(&hash) {
            return false;
        }
        while self.set.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.set.remove(&oldest);
                }
                None => break,
            }
        }
        self.set.insert(hash);
        self.order.push_back(hash);
        true
    }
    pub fn record_many<'a>(&mut self, hashes: impl IntoIterator<Item = &'a [u8; 32]>) {
        for hash in hashes {
            self.record(*hash);
        }
    }
}

/// Options for [`CrdsTableModel::select_pull_response`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullSelectionOptions {
    /// Explicit jitter in `0..timeout_ms/4` (no invented
    /// randomness; see [`pull_response_selected`]).
    pub jitter_ms: u64,
    pub timeout_ms: u64,
    /// Byte budget for selected value encodings; clamped to
    /// [`PUSH_PULL_MAX_PAYLOAD_BYTES`].
    pub max_total_bytes: usize,
    /// Exclude values whose owner has no fresh contact info
    /// in the table (only relevant with a shred-version gate;
    /// canonical-shaped default keeps unknown owners).
    pub exclude_unknown_owner: bool,
}

impl Default for PullSelectionOptions {
    fn default() -> Self {
        Self {
            jitter_ms: 0,
            timeout_ms: PULL_CRDS_TIMEOUT_MS,
            max_total_bytes: PUSH_PULL_MAX_PAYLOAD_BYTES,
            exclude_unknown_owner: false,
        }
    }
}

/// Options for [`CrdsTableModel::select_push_values`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushSelectionOptions {
    pub max_total_bytes: usize,
    pub exclude_unknown_owner: bool,
}

impl Default for PushSelectionOptions {
    fn default() -> Self {
        Self {
            max_total_bytes: PUSH_PULL_MAX_PAYLOAD_BYTES,
            exclude_unknown_owner: false,
        }
    }
}

/// Result of pull-response or push selection: exact value
/// encodings in deterministic identity-hash order, plus exact
/// exclusion tallies. Fields that do not apply to a direction
/// stay zero. Greedy budget packing skips a value that does
/// not fit and still considers smaller later values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionReport {
    pub values: Vec<Vec<u8>>,
    pub identity_hashes: Vec<[u8; 32]>,
    pub total_bytes: usize,
    pub considered: usize,
    pub excluded_filter: usize,
    pub excluded_shred_version: usize,
    pub excluded_unknown_owner: usize,
    pub excluded_pruned: usize,
    pub excluded_already_sent: usize,
    pub excluded_stale_or_future: usize,
    pub skipped_over_budget: usize,
}

impl CrdsTableModel {
    /// Admits one whole PushMessage/PullResponse datagram.
    /// Framing is atomic: a parse failure admits nothing.
    /// Per-value outcomes then follow table admission exactly,
    /// with in-batch identity-hash dedup and the per-batch
    /// distinct-owner cap applied before admission. Quotas
    /// charge the datagram sender (the relayer).
    pub fn admit_gossip_message(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
        limits: BatchLimits,
    ) -> Result<BatchAdmissionReport> {
        // Legacy entry: no transport identity available.
        // charge a shared legacy bucket, never the unauthenticated
        // claimed sender (spoofing it must not burn a peer's quota).
        // Prefer `admit_gossip_message_from` on any real socket path.
        self.admit_gossip_message_inner(datagram, now_ms, limits, None)
    }
    /// Quota attributed to transport source identity, not
    /// the unauthenticated claimed sender in the datagram.
    pub fn admit_gossip_message_from(
        &mut self,
        transport_source: [u8; 32],
        datagram: &[u8],
        now_ms: u64,
        limits: BatchLimits,
    ) -> Result<BatchAdmissionReport> {
        self.admit_gossip_message_inner(datagram, now_ms, limits, Some(transport_source))
    }
    fn admit_gossip_message_inner(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
        limits: BatchLimits,
        transport_source: Option<[u8; 32]>,
    ) -> Result<BatchAdmissionReport> {
        let parsed = parse_gossip_values_message(datagram)?;
        let max_owners = limits
            .max_distinct_owners
            .min(HARD_MAX_BATCH_DISTINCT_OWNERS);
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut owners: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut report = BatchAdmissionReport {
            kind: parsed.kind,
            sender: parsed.sender,
            outcomes: Vec::with_capacity(parsed.values.len()),
            inserted: 0,
            replaced: 0,
            duplicate: 0,
            outdated: 0,
            rejected: 0,
        };
        for batch_value in &parsed.values {
            let value = &batch_value.value;
            let outcome = if !seen.insert(value.identity_hash) {
                report.duplicate += 1;
                BatchOutcome::DuplicateInBatch
            } else if !owners.contains(&value.data.pubkey()) && owners.len() >= max_owners {
                report.rejected += 1;
                BatchOutcome::RejectedBatchOwnerCap
            } else {
                let admitted = self.admit_parsed(
                    Some(transport_source.unwrap_or([0u8; 32])),
                    value,
                    &batch_value.bytes,
                    now_ms,
                );
                match admitted {
                    AdmissionOutcome::Inserted => {
                        report.inserted += 1;
                        owners.insert(value.data.pubkey());
                    }
                    AdmissionOutcome::Replaced => {
                        report.replaced += 1;
                        owners.insert(value.data.pubkey());
                    }
                    // Duplicate/outdated owners count
                    // toward the batch distinct-owner cap too;
                    // only rejected values stay free,
                    // so a datagram of known-loser values from
                    // many owners cannot bypass the cap and
                    // force unbounded merge/evidence work.
                    AdmissionOutcome::Duplicate => {
                        report.duplicate += 1;
                        owners.insert(value.data.pubkey());
                    }
                    AdmissionOutcome::Outdated => {
                        report.outdated += 1;
                        owners.insert(value.data.pubkey());
                    }
                    // A rejected value (stale, forged,
                    // quota) does not consume a distinct-owner
                    // slot that a later valid owner in the same
                    // datagram could have used.
                    _ => report.rejected += 1,
                }
                BatchOutcome::Admitted(admitted)
            };
            report.outcomes.push(BatchValueOutcome {
                identity_hash: value.identity_hash,
                label: value.data.label(),
                outcome,
            });
        }
        Ok(report)
    }

    /// One contact-info decision shared by
    /// [`Self::contact_infos`], [`Self::peer_eligible`], and
    /// selection owner versions: among *fresh* views the
    /// modern entry is preferred over legacy, and only then
    /// are shred gate / socket applied. The three paths
    /// previously disagreed — `contact_infos` gate-filtered
    /// before preferring (a fresh legacy entry could evade a
    /// fresh modern entry's shred mismatch), `peer_eligible`
    /// let even a stale modern entry veto a fresh legacy
    /// one, and owner versions used the receipt-clamped
    /// candidate wallclock instead of the view wallclock.
    /// Fail-closed reading: a fresh modern entry is the
    /// owner's current statement; a legacy entry only speaks
    /// when no fresh modern entry exists.
    fn contact_view_fresh(&self, view: &ContactInfoView, now_ms: u64) -> bool {
        !(now_ms.saturating_sub(view.wallclock) > self.config.max_age_ms && view.wallclock < now_ms)
            && !(view.wallclock.saturating_sub(now_ms) > self.config.max_future_ms
                && view.wallclock > now_ms)
    }

    /// Fresh, shred-version-gate-passing contact infos in the
    /// table, one per owner (fresh modern preferred over
    /// fresh legacy, gate applied to the preferred view),
    /// sorted by owner. Freshness uses the configured age /
    /// future windows. This is a local peer view, not a
    /// stake-weighted active set.
    pub fn contact_infos(&self, now_ms: u64) -> Vec<ContactInfoView> {
        let mut by_owner: BTreeMap<[u8; 32], ContactInfoView> = BTreeMap::new();
        for entry in self.entries.values() {
            if !matches!(
                entry.candidate.label,
                CrdsLabel::ContactInfo(_) | CrdsLabel::LegacyContactInfo(_)
            ) {
                continue;
            }
            // Admission-cached view, no reparse.
            let Some(view) = entry.cached_contact_view else {
                continue;
            };
            if !self.contact_view_fresh(&view, now_ms) {
                continue;
            }
            match by_owner.get(&view.owner) {
                Some(existing) if !existing.legacy || view.legacy => {}
                _ => {
                    by_owner.insert(view.owner, view);
                }
            }
        }
        by_owner
            .into_values()
            .filter(|view| self.config.shred_version_gate.allows(view.shred_version))
            .collect()
    }

    /// True when `owner` has a fresh, gate-passing contact
    /// info with a usable gossip socket. Eligibility only;
    /// stake, active-set membership, and reachability are not
    /// proven by anything here.
    pub fn peer_eligible(&self, owner: &[u8; 32], now_ms: u64) -> bool {
        // Direct label lookup (modern preferred), not a
        // full-table contact-info scan/reparse per query.
        for label in [
            CrdsLabel::ContactInfo(*owner),
            CrdsLabel::LegacyContactInfo(*owner),
        ] {
            let Some(entry) = self.entries.get(&label) else {
                continue;
            };
            let Some(view) = entry.cached_contact_view else {
                continue;
            };
            if !self.contact_view_fresh(&view, now_ms) {
                // A stale/future modern entry does not
                // veto a fresh legacy one; only a fresh
                // preferred view decides.
                continue;
            }
            // First fresh view (modern before legacy) decides,
            // exactly as in `contact_infos`: a fresh modern
            // entry failing the gate or lacking a usable
            // socket is not resurrected by a legacy entry.
            return self.config.shred_version_gate.allows(view.shred_version)
                && view.gossip_socket.is_some();
        }
        false
    }

    /// Shred-gate decision for one stored entry at selection
    /// time: the value's own shred version if it carries one,
    /// else its owner's fresh contact-info version, else
    /// unknown-owner policy. Returns `Err(true)` for
    /// gate-rejected, `Err(false)` for unknown-owner-excluded.
    fn selection_gate(
        &self,
        entry: &TableEntry,
        owner_versions: &BTreeMap<[u8; 32], u16>,
        exclude_unknown_owner: bool,
    ) -> std::result::Result<(), bool> {
        if self.config.shred_version_gate.expected().is_none() {
            return Ok(());
        }
        // Values carrying a version were gated at admission;
        // re-check so a gate tightened after admission (new
        // table config) still filters selection. The
        // admission-cached version, never a reparse.
        if let Some(got) = entry.cached_shred_version {
            return if self.config.shred_version_gate.allows(got) {
                Ok(())
            } else {
                Err(true)
            };
        }
        match owner_versions.get(&entry.candidate.label.pubkey()) {
            Some(version) => {
                if self.config.shred_version_gate.allows(*version) {
                    Ok(())
                } else {
                    Err(true)
                }
            }
            None => {
                if exclude_unknown_owner {
                    Err(false)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn owner_versions(&self, now_ms: u64) -> BTreeMap<[u8; 32], u16> {
        // Ungated view for selection: contact_infos() already
        // drops gate failures, which would mislabel a known
        // mismatched owner as unknown. Rebuild from entries.
        let mut versions: BTreeMap<[u8; 32], (bool, u16)> = BTreeMap::new();
        for entry in self.entries.values() {
            if !matches!(
                entry.candidate.label,
                CrdsLabel::ContactInfo(_) | CrdsLabel::LegacyContactInfo(_)
            ) {
                continue;
            }
            let Some(view) = entry.cached_contact_view else {
                continue;
            };
            // Freshness on the view (original)
            // wallclock, as in `contact_infos` — the
            // receipt-clamped candidate wallclock dropped a
            // future-dated-but-fresh owner's version early
            // and disagreed with the listed contact infos.
            // Future contact info beyond the window
            // must not supply gate version.
            if !self.contact_view_fresh(&view, now_ms) {
                continue;
            }
            match versions.get(&view.owner) {
                Some((legacy, _)) if !legacy || view.legacy => {}
                _ => {
                    versions.insert(view.owner, (view.legacy, view.shred_version));
                }
            }
        }
        versions
            .into_iter()
            .map(|(owner, (_, version))| (owner, version))
            .collect()
    }

    fn sorted_entries(&self) -> Vec<&TableEntry> {
        let mut entries: Vec<&TableEntry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.candidate.identity_hash);
        // Rotate the starting point each selection.
        if !entries.is_empty() {
            let start = self.selection_cursor.get() % entries.len();
            entries.rotate_left(start);
        }
        entries
    }

    fn advance_selection_cursor(&self, selected: usize) {
        self.selection_cursor
            .set(self.selection_cursor.get().saturating_add(selected.max(1)));
    }

    /// Selects pull-response values for one parsed filter:
    /// partition + Bloom-absence + caller-wallclock/jitter
    /// predicate, stale exclusion, shred-version owner
    /// filtering, deterministic order, byte budget. The
    /// caller still checks caller freshness/signature and
    /// encodes the response datagram.
    pub fn select_pull_response(
        &self,
        filter: &ParsedCrdsFilter,
        caller_wallclock: u64,
        options: PullSelectionOptions,
        now_ms: u64,
    ) -> Result<SelectionReport> {
        // Validate filter, timeout, jitter, and caller
        // freshness up front, even on an empty table: a stale
        // or future caller, an unbounded timeout widening the
        // freshness window, or a malformed filter must not
        // silently select (or silently select nothing).
        validate_crds_filter(filter)?;
        if options.timeout_ms == 0 || options.timeout_ms > HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS {
            return Err(GossipCrdsError::BoundExceeded(
                "pull selection timeout outside local bounds",
            ));
        }
        pull_response_selected(
            filter,
            &[0u8; 32],
            0,
            caller_wallclock,
            options.jitter_ms,
            options.timeout_ms,
        )?;
        if !pull_caller_fresh(caller_wallclock, now_ms, options.timeout_ms) {
            return Err(GossipCrdsError::BoundExceeded(
                "pull caller outside freshness window",
            ));
        }
        let budget = options.max_total_bytes.min(PUSH_PULL_MAX_PAYLOAD_BYTES);
        let owner_versions = self.owner_versions(now_ms);
        let mut report = SelectionReport::default();
        for entry in self.sorted_entries() {
            report.considered += 1;
            let wallclock = entry.candidate.wallclock;
            if (now_ms.saturating_sub(wallclock) > self.config.max_age_ms && wallclock < now_ms)
                || (wallclock.saturating_sub(now_ms) > self.config.max_future_ms
                    && wallclock > now_ms)
            {
                report.excluded_stale_or_future += 1;
                continue;
            }
            if !pull_response_selected(
                filter,
                &entry.candidate.identity_hash,
                wallclock,
                caller_wallclock,
                options.jitter_ms,
                options.timeout_ms,
            )? {
                report.excluded_filter += 1;
                continue;
            }
            match self.selection_gate(entry, &owner_versions, options.exclude_unknown_owner) {
                Ok(()) => {}
                Err(true) => {
                    report.excluded_shred_version += 1;
                    continue;
                }
                Err(false) => {
                    report.excluded_unknown_owner += 1;
                    continue;
                }
            }
            if report.total_bytes.saturating_add(entry.value_bytes.len()) > budget {
                report.skipped_over_budget += 1;
                continue;
            }
            report.total_bytes += entry.value_bytes.len();
            report.identity_hashes.push(entry.candidate.identity_hash);
            report.values.push(entry.value_bytes.clone());
        }
        self.advance_selection_cursor(report.values.len());
        Ok(report)
    }

    /// Selects values to push to `peer`: freshness window,
    /// prune suppression (with the NodeInstance force-push
    /// exception), already-sent dedup, shred-version owner
    /// filtering, deterministic order, byte budget. Record
    /// the returned hashes in the peer's [`PushDedup`] only
    /// after the datagram is actually sent.
    pub fn select_push_values(
        &self,
        peer: &[u8; 32],
        prune: &PruneState,
        already_sent: &PushDedup,
        options: PushSelectionOptions,
        now_ms: u64,
    ) -> SelectionReport {
        let budget = options.max_total_bytes.min(PUSH_PULL_MAX_PAYLOAD_BYTES);
        let owner_versions = self.owner_versions(now_ms);
        let mut report = SelectionReport::default();
        for entry in self.sorted_entries() {
            report.considered += 1;
            let wallclock = entry.candidate.wallclock;
            let stale =
                now_ms.saturating_sub(wallclock) > self.config.max_age_ms && wallclock < now_ms;
            let future =
                wallclock.saturating_sub(now_ms) > self.config.max_future_ms && wallclock > now_ms;
            if stale || future {
                report.excluded_stale_or_future += 1;
                continue;
            }
            let owner = entry.candidate.label.pubkey();
            let is_node_instance_for_peer =
                matches!(entry.candidate.label, CrdsLabel::NodeInstance(_)) && owner == *peer;
            if !prune.should_push(peer, &owner, is_node_instance_for_peer, now_ms) {
                report.excluded_pruned += 1;
                continue;
            }
            if already_sent.contains(&entry.candidate.identity_hash) {
                report.excluded_already_sent += 1;
                continue;
            }
            match self.selection_gate(entry, &owner_versions, options.exclude_unknown_owner) {
                Ok(()) => {}
                Err(true) => {
                    report.excluded_shred_version += 1;
                    continue;
                }
                Err(false) => {
                    report.excluded_unknown_owner += 1;
                    continue;
                }
            }
            if report.total_bytes.saturating_add(entry.value_bytes.len()) > budget {
                report.skipped_over_budget += 1;
                continue;
            }
            report.total_bytes += entry.value_bytes.len();
            report.identity_hashes.push(entry.candidate.identity_hash);
            report.values.push(entry.value_bytes.clone());
        }
        self.advance_selection_cursor(report.values.len());
        report
    }
}

// ---------------------------------------------------------------------
// Live-compat handshake / contact-info exchange simulation (bounded,
// in-memory only: no socket, no peer contacted, no keys held)
// ---------------------------------------------------------------------

/// Label for every result from the handshake simulation. The
/// simulation moves exact, host-supplied signed datagram bytes
/// between two in-memory tables through the same parse / verify /
/// admission / selection / encode paths a live path would use, but
/// transport identity is asserted by the caller, ping/pong
/// authentication is not modelled, and nothing here proves
/// compatibility with a running reference client or devnet peer.
pub const HANDSHAKE_SIM_LABEL: &str = "in-memory gossip handshake simulation only: \
    exact signed bytes through local parse/verify/admit/select/encode paths, \
    no socket opened, no peer contacted, no keys held, transport identity \
    caller-asserted, ping/pong authentication not modelled, not live-compat proof";

/// Hard cap on handshake rounds (local policy).
pub const HARD_MAX_HANDSHAKE_ROUNDS: usize = 16;
/// Hard cap on total simulated datagram bytes per handshake
/// (local policy; each datagram also fits the UDP ceiling).
pub const HARD_MAX_HANDSHAKE_TOTAL_BYTES: usize = 65_536;
/// Hard cap on identity hashes folded into one pull filter.
pub const HARD_MAX_HANDSHAKE_FILTER_HASHES: usize = 4_096;
/// Default Bloom bit length for simulated pull filters.
pub const HANDSHAKE_FILTER_BIT_LEN: u64 = 1_024;
/// Hard cap on the simulated pull timeout (local policy; the
/// canonical value is [`PULL_CRDS_TIMEOUT_MS`]). Without it a
/// caller could widen the caller-freshness window without
/// bound and call stale callers fresh.
pub const HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS: u64 = 60_000;
/// Hard cap on host-supplied pre-signed prune datagrams in one
/// live-exchange simulation (both directions combined).
pub const HARD_MAX_LIVE_PRUNE_DATAGRAMS: usize = 64;
/// Hard cap on simulated time advanced between live-exchange
/// rounds, so a round step cannot silently age every value
/// past the pull freshness window in one jump.
pub const HARD_MAX_LIVE_ROUND_STEP_MS: u64 = PULL_CRDS_TIMEOUT_MS;

/// Bounds for one handshake simulation. Every field is clamped to
/// its hard cap in [`HandshakeLimits::clamped`]; zero rounds /
/// zero total bytes / zero values-per-message are rejected, never
/// silently widened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeLimits {
    pub max_rounds: usize,
    pub max_total_bytes: usize,
    pub max_values_per_message: usize,
    pub max_filter_hashes: usize,
    /// Pull caller freshness / selection timeout.
    pub pull_timeout_ms: u64,
    /// Explicit pull jitter, must satisfy the pinned
    /// `jitter < timeout/4` rule (0 always valid).
    pub jitter_ms: u64,
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            max_rounds: 4,
            max_total_bytes: 16_384,
            max_values_per_message: MAX_VALUES_PER_PUSH_PULL_DATAGRAM,
            max_filter_hashes: 1_024,
            pull_timeout_ms: PULL_CRDS_TIMEOUT_MS,
            jitter_ms: 0,
        }
    }
}

impl HandshakeLimits {
    pub fn clamped(self) -> Result<Self> {
        if self.max_rounds == 0 || self.max_total_bytes == 0 || self.max_values_per_message == 0 {
            return Err(GossipCrdsError::BoundExceeded(
                "handshake limit of zero rounds/bytes/values",
            ));
        }
        if self.pull_timeout_ms == 0 {
            return Err(GossipCrdsError::BoundExceeded(
                "handshake pull timeout of zero",
            ));
        }
        let pull_timeout_ms = self.pull_timeout_ms.min(HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS);
        // Reuse the pinned jitter rule exactly, against the
        // clamped timeout actually used by the simulation.
        pull_response_selected(
            &build_crds_filter(&[], &[1], 64)?,
            &[0u8; 32],
            0,
            0,
            self.jitter_ms,
            pull_timeout_ms,
        )?;
        Ok(Self {
            max_rounds: self.max_rounds.min(HARD_MAX_HANDSHAKE_ROUNDS),
            max_total_bytes: self.max_total_bytes.min(HARD_MAX_HANDSHAKE_TOTAL_BYTES),
            max_values_per_message: self
                .max_values_per_message
                .min(MAX_VALUES_PER_PUSH_PULL_DATAGRAM),
            max_filter_hashes: self.max_filter_hashes.min(HARD_MAX_HANDSHAKE_FILTER_HASHES),
            pull_timeout_ms,
            jitter_ms: self.jitter_ms,
        })
    }
}

/// Build a full-partition Bloom filter (`mask = !0`, `mask_bits =
/// 0`) containing `known_hashes`, in the exact grammar
/// [`parse_crds_filter_prefix`] accepts. Bounded: at most
/// [`HARD_MAX_HANDSHAKE_FILTER_HASHES`] hashes, 1..=[`MAX_FILTER_KEYS`]
/// keys, `bit_len` in `64..=`[`MAX_FILTER_BIT_LEN`]. A hash in the
/// filter is suppressed from pull responses; false positives only
/// delay a value to a later push/pull, they never admit anything.
pub fn build_crds_filter(
    known_hashes: &[[u8; 32]],
    keys: &[u64],
    bit_len: u64,
) -> Result<ParsedCrdsFilter> {
    if known_hashes.len() > HARD_MAX_HANDSHAKE_FILTER_HASHES {
        return Err(GossipCrdsError::BoundExceeded(
            "pull filter hash count exceeds local cap",
        ));
    }
    if keys.is_empty() || keys.len() > MAX_FILTER_KEYS {
        return Err(GossipCrdsError::BoundExceeded(
            "pull filter key count outside local bounds",
        ));
    }
    if !(64..=MAX_FILTER_BIT_LEN).contains(&bit_len) {
        return Err(GossipCrdsError::BoundExceeded(
            "pull filter bit length outside local bounds",
        ));
    }
    let mut blocks = vec![0u64; bit_len.div_ceil(64) as usize];
    for hash in known_hashes {
        for key in keys {
            let pos = bloom_position(*key, hash, bit_len);
            blocks[(pos / 64) as usize] |= 1u64 << (pos % 64);
        }
    }
    let num_bits_set = blocks.iter().map(|b| u64::from(b.count_ones())).sum();
    Ok(ParsedCrdsFilter {
        keys: keys.to_vec(),
        blocks,
        bit_len,
        num_bits_set,
        mask: !0,
        mask_bits: 0,
    })
}

/// Fallible filter encoding. A directly constructed
/// filter must satisfy the same bounds parse enforces
/// (key/bit-length caps, exact block count, mask bound,
/// `num_bits_set` equal to the popcount within `bit_len`,
/// zero padding bits) before any bytes are produced;
/// otherwise an attacker-shaped struct could force an
/// unbounded allocation here or emit a filter no receiver
/// in this tree would accept.
pub fn try_encode_crds_filter(filter: &ParsedCrdsFilter) -> Result<Vec<u8>> {
    validate_crds_filter(filter)?;
    let mut popcount: u64 = 0;
    for (i, block) in filter.blocks.iter().enumerate() {
        let block_start = i as u64 * 64;
        if block_start + 64 <= filter.bit_len {
            popcount += u64::from(block.count_ones());
        } else {
            let valid = filter.bit_len - block_start;
            let valid_mask = if valid == 64 { !0 } else { (1u64 << valid) - 1 };
            if block & !valid_mask != 0 {
                return Err(GossipCrdsError::BoundExceeded(
                    "bloom padding bits above bit_len are set",
                ));
            }
            popcount += u64::from((block & valid_mask).count_ones());
        }
    }
    if popcount != filter.num_bits_set {
        return Err(GossipCrdsError::BoundExceeded(
            "bloom num_bits_set does not match popcount",
        ));
    }
    Ok(encode_crds_filter_unchecked(filter))
}

fn encode_crds_filter_unchecked(filter: &ParsedCrdsFilter) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(filter.keys.len() as u64).to_le_bytes());
    for key in &filter.keys {
        out.extend_from_slice(&key.to_le_bytes());
    }
    out.push(1);
    out.extend_from_slice(&(filter.blocks.len() as u64).to_le_bytes());
    for block in &filter.blocks {
        out.extend_from_slice(&block.to_le_bytes());
    }
    out.extend_from_slice(&filter.bit_len.to_le_bytes());
    out.extend_from_slice(&filter.num_bits_set.to_le_bytes());
    out.extend_from_slice(&filter.mask.to_le_bytes());
    out.extend_from_slice(&filter.mask_bits.to_le_bytes());
    out
}

/// Exact wire encoding of a [`ParsedCrdsFilter`] (inverse of
/// [`parse_crds_filter_prefix`] for filters this module builds;
/// re-parsing the output yields the same filter).
/// fail-closed for directly constructed filters outside
/// parse bounds — returns empty bytes, which never parse
/// as a filter, instead of allocating/emitting them.
/// Prefer [`try_encode_crds_filter`] to see the reason.
pub fn encode_crds_filter(filter: &ParsedCrdsFilter) -> Vec<u8> {
    try_encode_crds_filter(filter).unwrap_or_default()
}

/// Validate host-supplied signed contact-info value bytes: parses
/// exactly, is ContactInfo (11) or LegacyContactInfo (0), owner
/// equals `identity`, signature verifies under the owner. Holds no
/// key material: the value arrives pre-signed.
fn validate_contact_info_value(identity: &[u8; 32], value_bytes: &[u8]) -> Result<AnyCrdsValue> {
    if value_bytes.len() > PUSH_PULL_MAX_PAYLOAD_BYTES {
        return Err(GossipCrdsError::BoundExceeded(
            "contact-info value exceeds push/pull payload cap",
        ));
    }
    let value = parse_any_crds_value(value_bytes)?;
    match value.data.discriminant() {
        0 | 11 => {}
        other => return Err(GossipCrdsError::CallerNotContactInfo(other)),
    }
    if value.data.pubkey() != *identity {
        return Err(GossipCrdsError::Sanitize(
            "contact-info owner does not match node identity",
        ));
    }
    verify_any_crds_value_signature(value_bytes, &value)?;
    Ok(value)
}

/// Encode one PullRequest datagram (discriminant 0): full-partition
/// filter over `known_hashes` plus the caller's exact signed
/// contact-info value. Fail-closed: caller value is validated as
/// in [`validate_contact_info_value`] and the datagram must fit
/// the UDP ceiling, otherwise nothing is produced.
pub fn encode_pull_request_datagram(
    caller_identity: &[u8; 32],
    caller_contact_info_value: &[u8],
    known_hashes: &[[u8; 32]],
) -> Result<Vec<u8>> {
    validate_contact_info_value(caller_identity, caller_contact_info_value)?;
    let filter = build_crds_filter(known_hashes, &[1, 2], HANDSHAKE_FILTER_BIT_LEN)?;
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(encode_crds_filter(&filter));
    out.extend_from_slice(caller_contact_info_value);
    if out.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipCrdsError::OversizedDatagram(out.len()));
    }
    Ok(out)
}

/// Pure contact-info compatibility verdict between two views.
/// Order is deterministic: same identity, shred-version mismatch
/// (both known and different; `0` is unknown, never a mismatch),
/// stale, future, missing gossip socket, compatible. Freshness
/// windows are caller policy, mirroring table admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactInfoCompat {
    Compatible,
    /// Zero local or remote identity; never compatible.
    InvalidIdentity,
    SameIdentity,
    ShredVersionMismatch {
        local: u16,
        remote: u16,
    },
    Stale {
        age_ms: u64,
    },
    Future {
        ahead_ms: u64,
    },
    MissingGossipSocket,
}

impl ContactInfoCompat {
    pub fn as_str(self) -> &'static str {
        match self {
            ContactInfoCompat::Compatible => "compatible",
            ContactInfoCompat::InvalidIdentity => "invalid-identity",
            ContactInfoCompat::SameIdentity => "same-identity",
            ContactInfoCompat::ShredVersionMismatch { .. } => "shred-version-mismatch",
            ContactInfoCompat::Stale { .. } => "stale",
            ContactInfoCompat::Future { .. } => "future",
            ContactInfoCompat::MissingGossipSocket => "missing-gossip-socket",
        }
    }
}

pub fn assess_contact_info_compat(
    local: &ContactInfoView,
    remote: &ContactInfoView,
    now_ms: u64,
    max_age_ms: u64,
    max_future_ms: u64,
) -> ContactInfoCompat {
    if local.owner == [0u8; 32] || remote.owner == [0u8; 32] {
        return ContactInfoCompat::InvalidIdentity;
    }
    if local.owner == remote.owner {
        return ContactInfoCompat::SameIdentity;
    }
    if local.shred_version != 0
        && remote.shred_version != 0
        && local.shred_version != remote.shred_version
    {
        return ContactInfoCompat::ShredVersionMismatch {
            local: local.shred_version,
            remote: remote.shred_version,
        };
    }
    if remote.wallclock < now_ms && now_ms - remote.wallclock > max_age_ms {
        return ContactInfoCompat::Stale {
            age_ms: now_ms - remote.wallclock,
        };
    }
    if remote.wallclock > now_ms && remote.wallclock - now_ms > max_future_ms {
        return ContactInfoCompat::Future {
            ahead_ms: remote.wallclock - now_ms,
        };
    }
    // A directly constructed view must not smuggle a
    // private/loopback/zero-port/multicast gossip socket
    // past the public-only policy table views already
    // enforce; unusable reads as missing, never compatible.
    match remote.gossip_socket {
        Some(socket)
            if socket.port() != 0
                && !socket.ip().is_unspecified()
                && !socket.ip().is_multicast()
                && is_public_ip(socket.ip()) => {}
        _ => return ContactInfoCompat::MissingGossipSocket,
    }
    ContactInfoCompat::Compatible
}

/// One simulated gossip node: caller-asserted identity, its exact
/// pre-signed contact-info value, and its CRDS table (seeded with
/// its own contact info). No key material, no socket.
pub struct HandshakeNode {
    identity: [u8; 32],
    contact_info_value: Vec<u8>,
    contact_info_view: ContactInfoView,
    table: CrdsTableModel,
    /// Suppressions this node must honour when pushing:
    /// prunes addressed to this node, keyed by the peer that
    /// sent them. Empty until a prune datagram is applied.
    prune_state: PruneState,
}

impl HandshakeNode {
    /// Validate the contact-info value and seed the table with it.
    /// Fails closed when the value does not parse/verify, the
    /// owner differs from `identity`, or table admission rejects
    /// it at `now_ms` (stale/future/shred-gate/quota).
    pub fn new(
        identity: [u8; 32],
        contact_info_value: Vec<u8>,
        table_config: TableConfig,
        now_ms: u64,
    ) -> Result<Self> {
        let value = validate_contact_info_value(&identity, &contact_info_value)?;
        let contact_info_view =
            value
                .data
                .contact_info_view()
                .ok_or(GossipCrdsError::CallerNotContactInfo(
                    value.data.discriminant(),
                ))?;
        let mut table = CrdsTableModel::new(table_config);
        match table.admit(Some(identity), &contact_info_value, now_ms)? {
            AdmissionOutcome::Inserted
            | AdmissionOutcome::Replaced
            | AdmissionOutcome::Duplicate => {}
            _ => {
                return Err(GossipCrdsError::BoundExceeded(
                    "own contact info rejected by table admission",
                ));
            }
        }
        Ok(Self {
            identity,
            contact_info_value,
            contact_info_view,
            table,
            prune_state: PruneState::new(identity),
        })
    }

    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }
    pub fn contact_info_view(&self) -> ContactInfoView {
        self.contact_info_view
    }
    pub fn table(&self) -> &CrdsTableModel {
        &self.table
    }
    pub fn table_mut(&mut self) -> &mut CrdsTableModel {
        &mut self.table
    }
    pub fn prune_state(&self) -> &PruneState {
        &self.prune_state
    }
    /// Parse and apply one exact PruneMessage datagram
    /// addressed to this node. Signature, destination,
    /// freshness, and quota rules are [`PruneState::apply`]'s
    /// (shared legacy verify bucket); a framing failure is an
    /// error and records nothing. Prefer
    /// [`Self::apply_prune_datagram_from`] on a socket path.
    pub fn apply_prune_datagram(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<PruneApplyOutcome> {
        let prune = parse_prune_message(datagram)?;
        Ok(self.prune_state.apply(&prune, now_ms))
    }
    /// Like [`Self::apply_prune_datagram`], but the
    /// prune verification budget charges `transport_peer`
    /// (the authenticated socket source identity), so forged
    /// prunes claiming another pubkey cannot burn that
    /// pubkey's budget.
    pub fn apply_prune_datagram_from(
        &mut self,
        transport_peer: [u8; 32],
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<PruneApplyOutcome> {
        let prune = parse_prune_message(datagram)?;
        Ok(self.prune_state.apply_from(transport_peer, &prune, now_ms))
    }
    /// True when pushing `origin`'s values to `peer` is
    /// currently prune-suppressed for this node.
    pub fn push_suppressed(&self, peer: &[u8; 32], origin: &[u8; 32], now_ms: u64) -> bool {
        self.prune_state.is_suppressed(peer, origin, now_ms)
    }
    /// True when this node's table holds a fresh, gate-passing
    /// contact info with a gossip socket for `peer`.
    pub fn knows_peer(&self, peer: &[u8; 32], now_ms: u64) -> bool {
        self.table.peer_eligible(peer, now_ms)
    }
    /// Identity hashes in the table, deterministic order, capped
    /// at `limit`; second field reports truncation.
    fn identity_hashes(&self, limit: usize) -> (Vec<[u8; 32]>, bool) {
        let mut hashes: Vec<[u8; 32]> = self
            .table
            .entries
            .values()
            .map(|entry| entry.candidate.identity_hash)
            .collect();
        hashes.sort_unstable();
        let truncated = hashes.len() > limit;
        hashes.truncate(limit);
        (hashes, truncated)
    }
}

/// Why a handshake simulation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeStopped {
    /// Both nodes know each other as eligible peers.
    Converged,
    /// A full round inserted/replaced nothing and convergence was
    /// not reached (e.g. shred-gate rejection); further identical
    /// rounds cannot progress.
    NoProgress,
    MaxRounds,
    TotalByteBudget,
    /// A pull caller wallclock was outside the freshness window;
    /// that direction was not answered.
    CallerStale,
}

impl HandshakeStopped {
    pub fn as_str(self) -> &'static str {
        match self {
            HandshakeStopped::Converged => "converged",
            HandshakeStopped::NoProgress => "no-progress",
            HandshakeStopped::MaxRounds => "max-rounds",
            HandshakeStopped::TotalByteBudget => "total-byte-budget",
            HandshakeStopped::CallerStale => "caller-stale",
        }
    }
}

/// Exact tallies of one handshake simulation. `converged` means
/// both tables hold each other's fresh, gate-passing, dialable
/// contact info at `now_ms` — nothing about stake, active set,
/// reachability, or a live peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeReport {
    pub label: &'static str,
    pub rounds_run: usize,
    pub datagrams_sent: usize,
    pub bytes_sent: usize,
    pub pull_requests: usize,
    pub pull_responses: usize,
    pub push_messages: usize,
    pub values_inserted: usize,
    pub values_replaced: usize,
    pub values_duplicate: usize,
    pub values_outdated: usize,
    pub values_rejected: usize,
    /// Values selected but withheld by the per-message count cap.
    pub values_withheld_by_cap: usize,
    /// Pull filters truncated by the filter-hash cap.
    pub filters_truncated: usize,
    pub a_knows_b: bool,
    pub b_knows_a: bool,
    pub converged: bool,
    pub stopped: HandshakeStopped,
    pub compat_a_view_of_b: ContactInfoCompat,
    pub compat_b_view_of_a: ContactInfoCompat,
}

struct HandshakeState {
    limits: HandshakeLimits,
    report: HandshakeReport,
    push_dedup_ab: PushDedup,
    push_dedup_ba: PushDedup,
    prune_datagrams_delivered: usize,
    prune_applied: usize,
    prune_rejected: usize,
    prune_origins_recorded: usize,
    push_values_excluded_pruned: usize,
}

impl HandshakeState {
    /// Account one datagram against the total byte budget before
    /// it is "sent". False = budget exhausted, send nothing.
    fn charge_datagram(&mut self, len: usize) -> bool {
        if self.report.bytes_sent.saturating_add(len) > self.limits.max_total_bytes {
            return false;
        }
        self.report.bytes_sent += len;
        self.report.datagrams_sent += 1;
        true
    }
    fn tally_batch(&mut self, batch: &BatchAdmissionReport) {
        self.report.values_inserted += batch.inserted;
        self.report.values_replaced += batch.replaced;
        self.report.values_duplicate += batch.duplicate;
        self.report.values_outdated += batch.outdated;
        self.report.values_rejected += batch.rejected;
    }
    fn tally_admission(&mut self, outcome: AdmissionOutcome) {
        match outcome {
            AdmissionOutcome::Inserted => self.report.values_inserted += 1,
            AdmissionOutcome::Replaced => self.report.values_replaced += 1,
            AdmissionOutcome::Duplicate => self.report.values_duplicate += 1,
            AdmissionOutcome::Outdated => self.report.values_outdated += 1,
            _ => self.report.values_rejected += 1,
        }
    }
    /// Encode + admit one values datagram from `sender` into
    /// `receiver`, applying the per-message count cap. Returns
    /// `None` when the byte budget stops the send, otherwise
    /// how many values were actually sent (values withheld by
    /// the count cap are tallied only on a real send, and must
    /// never be marked already-sent by the caller).
    fn send_values(
        &mut self,
        kind: GossipValuesKind,
        sender: [u8; 32],
        values: Vec<Vec<u8>>,
        receiver: &mut HandshakeNode,
        now_ms: u64,
    ) -> Result<Option<usize>> {
        if values.is_empty() {
            return Ok(Some(0));
        }
        let withheld = values
            .len()
            .saturating_sub(self.limits.max_values_per_message);
        let values: Vec<&[u8]> = values
            .iter()
            .take(self.limits.max_values_per_message)
            .map(|value| value.as_slice())
            .collect();
        let sent_count = values.len();
        let datagram = encode_gossip_values_message(kind, &sender, &values)?;
        if !self.charge_datagram(datagram.len()) {
            return Ok(None);
        }
        self.report.values_withheld_by_cap += withheld;
        match kind {
            GossipValuesKind::PullResponse => self.report.pull_responses += 1,
            GossipValuesKind::PushMessage => self.report.push_messages += 1,
        }
        let batch = receiver.table.admit_gossip_message_from(
            sender,
            &datagram,
            now_ms,
            BatchLimits::default(),
        )?;
        self.tally_batch(&batch);
        Ok(Some(sent_count))
    }
}

/// One pull direction: `requester` sends a PullRequest carrying
/// its contact info and a filter over what it already holds;
/// `responder` parses, freshness- and signature-checks the caller,
/// admits the caller's contact info, selects a pull response
/// under byte budget, and the requester admits it. Returns
/// `Ok(false)` when the byte budget stops a send.
fn handshake_pull(
    state: &mut HandshakeState,
    requester: &mut HandshakeNode,
    responder: &mut HandshakeNode,
    now_ms: u64,
    caller_stale: &mut bool,
) -> Result<bool> {
    let (known, truncated) = requester.identity_hashes(state.limits.max_filter_hashes);
    if truncated {
        state.report.filters_truncated += 1;
    }
    let datagram =
        encode_pull_request_datagram(&requester.identity, &requester.contact_info_value, &known)?;
    if !state.charge_datagram(datagram.len()) {
        return Ok(false);
    }
    state.report.pull_requests += 1;
    let request = parse_pull_request(&datagram)?;
    let caller_bytes = &datagram[datagram.len() - requester.contact_info_value.len()..];
    verify_any_crds_value_signature(caller_bytes, &request.caller)?;
    if !pull_caller_fresh(
        request.caller.data.wallclock(),
        now_ms,
        state.limits.pull_timeout_ms,
    ) {
        *caller_stale = true;
        return Ok(true);
    }
    let outcome = responder
        .table
        .admit(Some(requester.identity), caller_bytes, now_ms)?;
    state.tally_admission(outcome);
    let selection = responder.table.select_pull_response(
        &request.filter,
        request.caller.data.wallclock(),
        PullSelectionOptions {
            jitter_ms: state.limits.jitter_ms,
            timeout_ms: state.limits.pull_timeout_ms,
            max_total_bytes: PUSH_PULL_MAX_PAYLOAD_BYTES,
            exclude_unknown_owner: false,
        },
        now_ms,
    )?;
    let responder_identity = responder.identity;
    Ok(state
        .send_values(
            GossipValuesKind::PullResponse,
            responder_identity,
            selection.values,
            requester,
            now_ms,
        )?
        .is_some())
}

/// One push direction: `sender` selects values for `receiver`
/// under the sender's real prune state (prunes the receiver
/// previously addressed to the sender, NodeInstance force-push
/// exception included), already-sent dedup, freshness, shred
/// gate, and byte budget; receiver admits the PushMessage.
/// Only hashes actually sent are recorded in dedup: a value
/// withheld by the per-message cap stays eligible next round.
fn handshake_push(
    state: &mut HandshakeState,
    sender: &mut HandshakeNode,
    receiver: &mut HandshakeNode,
    dedup: &mut PushDedup,
    now_ms: u64,
) -> Result<bool> {
    let selection = sender.table.select_push_values(
        &receiver.identity,
        &sender.prune_state,
        dedup,
        PushSelectionOptions::default(),
        now_ms,
    );
    state.push_values_excluded_pruned += selection.excluded_pruned;
    let selected_hashes = selection.identity_hashes.clone();
    let sender_identity = sender.identity;
    let sent = state.send_values(
        GossipValuesKind::PushMessage,
        sender_identity,
        selection.values,
        receiver,
        now_ms,
    )?;
    match sent {
        Some(sent_count) => {
            dedup.record_many(selected_hashes.iter().take(sent_count));
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Options for [`simulate_gossip_live_exchange`]: handshake
/// limits, simulated time advanced between rounds, and
/// host-supplied pre-signed prune datagrams delivered (and
/// charged to the byte budget) before round 1. A prune
/// datagram in `prune_datagrams_to_a` must be signed by B and
/// addressed to A, and vice versa; anything else is counted
/// rejected and records nothing. The simulation never signs:
/// without host-supplied prune bytes, no prune is invented.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveExchangeOptions {
    pub limits: HandshakeLimits,
    /// Simulated milliseconds between rounds, clamped to
    /// [`HARD_MAX_LIVE_ROUND_STEP_MS`]. Advancing time is how
    /// prune expiry (500 ms) and value staleness are exercised.
    pub round_step_ms: u64,
    pub prune_datagrams_to_a: Vec<Vec<u8>>,
    pub prune_datagrams_to_b: Vec<Vec<u8>>,
}

/// Exact tallies of one live-exchange simulation: the
/// handshake report plus prune delivery/application and
/// push values withheld by prune suppression. Same honesty
/// boundary as [`HANDSHAKE_SIM_LABEL`]: in-memory only, no
/// socket, no peer, no keys, not live-compat proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveExchangeReport {
    pub handshake: HandshakeReport,
    /// Prune datagrams charged to the byte budget and handed
    /// to their destination node (applied or rejected).
    pub prune_datagrams_delivered: usize,
    pub prune_applied: usize,
    /// Framing failure, wrong signer/destination for the
    /// direction, expiry, future-dating, bad signature, or
    /// quota: counted, never silently dropped.
    pub prune_rejected: usize,
    pub prune_origins_recorded: usize,
    /// Push-selection values excluded by prune suppression
    /// across all rounds and both directions.
    pub push_values_excluded_pruned: usize,
    /// Simulated time of the last round run (`now_ms` when no
    /// round ran).
    pub final_now_ms: u64,
}

/// Simulate a bounded contact-info handshake between two nodes:
/// per round, pull A→B, pull B→A, push A→B, push B→A, through
/// exact datagram bytes and the real parse/verify/admit/select/
/// encode paths. Stops on convergence, no progress, round cap, or
/// total byte budget — whichever first. Same-identity nodes are
/// rejected. See [`HANDSHAKE_SIM_LABEL`] for what this does not
/// prove.
pub fn simulate_contact_info_handshake(
    a: &mut HandshakeNode,
    b: &mut HandshakeNode,
    now_ms: u64,
    limits: HandshakeLimits,
) -> Result<HandshakeReport> {
    Ok(simulate_gossip_live_exchange(
        a,
        b,
        now_ms,
        LiveExchangeOptions {
            limits,
            ..LiveExchangeOptions::default()
        },
    )?
    .handshake)
}

/// Bounded push/pull/prune live-compat simulation: deliver the
/// host-supplied pre-signed prune datagrams, then run handshake
/// rounds at `now_ms`, `now_ms + step`, … with push selection
/// honouring each sender's prune state. Prune count above
/// [`HARD_MAX_LIVE_PRUNE_DATAGRAMS`] rejects before anything is
/// delivered; every datagram (prune included) is charged to
/// the total byte budget before it is handed over.
pub fn simulate_gossip_live_exchange(
    a: &mut HandshakeNode,
    b: &mut HandshakeNode,
    now_ms: u64,
    options: LiveExchangeOptions,
) -> Result<LiveExchangeReport> {
    if a.identity == b.identity {
        return Err(GossipCrdsError::Sanitize(
            "handshake nodes share one identity",
        ));
    }
    let prune_total = options
        .prune_datagrams_to_a
        .len()
        .saturating_add(options.prune_datagrams_to_b.len());
    if prune_total > HARD_MAX_LIVE_PRUNE_DATAGRAMS {
        return Err(GossipCrdsError::BoundExceeded(
            "live-exchange prune datagram count exceeds local cap",
        ));
    }
    let limits = options.limits.clamped()?;
    let round_step_ms = options.round_step_ms.min(HARD_MAX_LIVE_ROUND_STEP_MS);
    let compat_a_view_of_b = assess_contact_info_compat(
        &a.contact_info_view,
        &b.contact_info_view,
        now_ms,
        PULL_CRDS_TIMEOUT_MS,
        PULL_CRDS_TIMEOUT_MS,
    );
    let compat_b_view_of_a = assess_contact_info_compat(
        &b.contact_info_view,
        &a.contact_info_view,
        now_ms,
        PULL_CRDS_TIMEOUT_MS,
        PULL_CRDS_TIMEOUT_MS,
    );
    let mut state = HandshakeState {
        limits,
        report: HandshakeReport {
            label: HANDSHAKE_SIM_LABEL,
            rounds_run: 0,
            datagrams_sent: 0,
            bytes_sent: 0,
            pull_requests: 0,
            pull_responses: 0,
            push_messages: 0,
            values_inserted: 0,
            values_replaced: 0,
            values_duplicate: 0,
            values_outdated: 0,
            values_rejected: 0,
            values_withheld_by_cap: 0,
            filters_truncated: 0,
            a_knows_b: false,
            b_knows_a: false,
            converged: false,
            stopped: HandshakeStopped::MaxRounds,
            compat_a_view_of_b,
            compat_b_view_of_a,
        },
        push_dedup_ab: PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
        push_dedup_ba: PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
        prune_datagrams_delivered: 0,
        prune_applied: 0,
        prune_rejected: 0,
        prune_origins_recorded: 0,
        push_values_excluded_pruned: 0,
    };
    // Prune delivery first, at now_ms, so round-1 push
    // selection already honours suppression. A datagram the
    // byte budget cannot cover stops the whole exchange
    // before any round, exactly like a values datagram.
    let mut budget_stopped = false;
    let (a_identity, b_identity) = (a.identity, b.identity);
    for (datagrams, receiver, expected_signer) in [
        (&options.prune_datagrams_to_a, &mut *a, b_identity),
        (&options.prune_datagrams_to_b, &mut *b, a_identity),
    ] {
        for datagram in datagrams {
            if !state.charge_datagram(datagram.len()) {
                budget_stopped = true;
                break;
            }
            state.prune_datagrams_delivered += 1;
            let direction_ok = parse_prune_message(datagram)
                .map(|prune| {
                    prune.pubkey == expected_signer && prune.destination == receiver.identity
                })
                .unwrap_or(false);
            let outcome = if direction_ok {
                // Direction is pinned to the expected
                // signer, so charge that transport identity.
                receiver.apply_prune_datagram_from(expected_signer, datagram, now_ms)
            } else {
                Err(GossipCrdsError::Sanitize(
                    "prune signer/destination does not match direction",
                ))
            };
            match outcome {
                Ok(PruneApplyOutcome::Applied { origins_recorded }) => {
                    state.prune_applied += 1;
                    state.prune_origins_recorded += origins_recorded;
                }
                _ => state.prune_rejected += 1,
            }
        }
        if budget_stopped {
            break;
        }
    }
    let mut caller_stale = false;
    let mut final_now_ms = now_ms;
    if budget_stopped {
        state.report.stopped = HandshakeStopped::TotalByteBudget;
    } else {
        for round in 1..=limits.max_rounds {
            let round_now_ms =
                now_ms.saturating_add(round_step_ms.saturating_mul((round - 1) as u64));
            final_now_ms = round_now_ms;
            state.report.rounds_run = round;
            let progress_before = state.report.values_inserted + state.report.values_replaced;
            let withheld_before = state.report.values_withheld_by_cap;
            let mut sent = handshake_pull(&mut state, a, b, round_now_ms, &mut caller_stale)?;
            if sent {
                sent = handshake_pull(&mut state, b, a, round_now_ms, &mut caller_stale)?;
            }
            if sent {
                // Borrow dedup out of state for the push call.
                let mut dedup = std::mem::replace(
                    &mut state.push_dedup_ab,
                    PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
                );
                sent = handshake_push(&mut state, a, b, &mut dedup, round_now_ms)?;
                state.push_dedup_ab = dedup;
            }
            if sent {
                let mut dedup = std::mem::replace(
                    &mut state.push_dedup_ba,
                    PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
                );
                sent = handshake_push(&mut state, b, a, &mut dedup, round_now_ms)?;
                state.push_dedup_ba = dedup;
            }
            state.report.a_knows_b = a.knows_peer(&b.identity, round_now_ms);
            state.report.b_knows_a = b.knows_peer(&a.identity, round_now_ms);
            state.report.converged = state.report.a_knows_b && state.report.b_knows_a;
            // Contact-info convergence alone does not stop the
            // exchange while the per-message cap withheld values
            // this round: those values are still in flight
            // (pull filters / push dedup surface them next
            // round), and stopping would silently drop gossip
            // propagation the simulation exists to exercise.
            let withheld_this_round = state.report.values_withheld_by_cap > withheld_before;
            if state.report.converged && !withheld_this_round {
                state.report.stopped = HandshakeStopped::Converged;
                break;
            }
            if !sent {
                state.report.stopped = HandshakeStopped::TotalByteBudget;
                break;
            }
            let progress = state.report.values_inserted + state.report.values_replaced;
            if progress == progress_before && !withheld_this_round {
                state.report.stopped = if caller_stale {
                    HandshakeStopped::CallerStale
                } else {
                    HandshakeStopped::NoProgress
                };
                break;
            }
            if round == limits.max_rounds {
                state.report.stopped = HandshakeStopped::MaxRounds;
            }
        }
    }
    Ok(LiveExchangeReport {
        handshake: state.report,
        prune_datagrams_delivered: state.prune_datagrams_delivered,
        prune_applied: state.prune_applied,
        prune_rejected: state.prune_rejected,
        prune_origins_recorded: state.prune_origins_recorded,
        push_values_excluded_pruned: state.push_values_excluded_pruned,
        final_now_ms,
    })
}

// ---------------------------------------------------------------------
// Feasible localhost live-proof harness (real UDP loopback)
// ---------------------------------------------------------------------

/// Label for every localhost live-proof result. This is the
/// strongest transport claim this module makes, and it is
/// deliberately narrow: real UDP datagrams between two
/// sockets bound to 127.0.0.1 ephemeral ports on this host,
/// through the exact parse/verify/admit/select/encode paths.
/// It is not a devnet join, not a reference-client
/// compatibility proof, and proves nothing about stake,
/// active set, ping/pong authentication, or reachability
/// beyond loopback.
pub const LOCALHOST_GOSSIP_PROOF_LABEL: &str = "localhost UDP loopback gossip proof only: \
    real datagrams over 127.0.0.1 ephemeral ports through local parse/verify/admit/select/encode \
    paths, no devnet peer contacted, no reference client, ping/pong authentication not modelled, \
    not live-cluster proof";

/// Read timeout for one expected loopback datagram. Loopback
/// delivery of a just-sent datagram is immediate; the timeout
/// only bounds a harness bug or a dropped datagram so the
/// proof fails closed instead of hanging.
pub const LOCALHOST_RECV_TIMEOUT_MS: u64 = 2_000;

/// Exact tallies of one localhost live proof. `converged`
/// means both tables hold each other's fresh, gate-passing,
/// dialable contact info after real socket exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalhostGossipProofReport {
    pub label: &'static str,
    pub a_addr: SocketAddr,
    pub b_addr: SocketAddr,
    pub rounds_run: usize,
    pub datagrams_sent: usize,
    pub datagrams_received: usize,
    pub bytes_sent: usize,
    pub bytes_received: usize,
    pub pull_requests: usize,
    pub pull_responses: usize,
    pub push_messages: usize,
    pub values_inserted: usize,
    pub values_replaced: usize,
    pub values_duplicate: usize,
    pub values_outdated: usize,
    pub values_rejected: usize,
    pub values_withheld_by_cap: usize,
    pub a_knows_b: bool,
    pub b_knows_a: bool,
    pub converged: bool,
    pub stopped: HandshakeStopped,
}

struct LocalhostLink {
    limits: HandshakeLimits,
    report: LocalhostGossipProofReport,
    push_dedup_ab: PushDedup,
    push_dedup_ba: PushDedup,
}

impl LocalhostLink {
    /// Send one datagram if the total byte budget allows it.
    /// `Ok(false)` = budget exhausted, nothing sent.
    fn send(&mut self, socket: &std::net::UdpSocket, datagram: &[u8]) -> Result<bool> {
        if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
            return Err(GossipCrdsError::OversizedDatagram(datagram.len()));
        }
        if self.report.bytes_sent.saturating_add(datagram.len()) > self.limits.max_total_bytes {
            return Ok(false);
        }
        // Sockets are `connect`ed to the peer loopback address
        // before the exchange (see `run_localhost_gossip_proof`),
        // so `send` can only reach that peer and the kernel
        // filters inbound datagrams to that exact source.
        let sent = socket
            .send(datagram)
            .map_err(|_| GossipCrdsError::LocalhostTransport("loopback send failed"))?;
        if sent != datagram.len() {
            return Err(GossipCrdsError::LocalhostTransport(
                "loopback send was partial",
            ));
        }
        self.report.bytes_sent += sent;
        self.report.datagrams_sent += 1;
        Ok(true)
    }
    /// Receive the one expected datagram. The socket is
    /// `connect`ed to the peer loopback address, so the kernel
    /// only delivers datagrams from that exact source; stray
    /// datagrams are never admitted. An oversized datagram or
    /// a timeout fails the proof closed.
    fn recv(&mut self, socket: &std::net::UdpSocket) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES + 1];
        let len = socket.recv(&mut buf).map_err(|_| {
            GossipCrdsError::LocalhostTransport("loopback recv failed or timed out")
        })?;
        if len > MAX_UDP_DATAGRAM_BYTES {
            return Err(GossipCrdsError::OversizedDatagram(len));
        }
        buf.truncate(len);
        self.report.bytes_received += len;
        self.report.datagrams_received += 1;
        Ok(buf)
    }
    fn tally_batch(&mut self, batch: &BatchAdmissionReport) {
        self.report.values_inserted += batch.inserted;
        self.report.values_replaced += batch.replaced;
        self.report.values_duplicate += batch.duplicate;
        self.report.values_outdated += batch.outdated;
        self.report.values_rejected += batch.rejected;
    }
    fn tally_admission(&mut self, outcome: AdmissionOutcome) {
        match outcome {
            AdmissionOutcome::Inserted => self.report.values_inserted += 1,
            AdmissionOutcome::Replaced => self.report.values_replaced += 1,
            AdmissionOutcome::Duplicate => self.report.values_duplicate += 1,
            AdmissionOutcome::Outdated => self.report.values_outdated += 1,
            _ => self.report.values_rejected += 1,
        }
    }
    /// Encode, send, receive, and admit one values datagram
    /// over the wire. `Ok(None)` = byte budget stopped the
    /// send; otherwise how many values were actually sent.
    #[allow(clippy::too_many_arguments)]
    fn send_values(
        &mut self,
        kind: GossipValuesKind,
        sender: [u8; 32],
        sender_socket: &std::net::UdpSocket,
        receiver_socket: &std::net::UdpSocket,
        values: Vec<Vec<u8>>,
        receiver: &mut HandshakeNode,
        now_ms: u64,
    ) -> Result<Option<usize>> {
        if values.is_empty() {
            return Ok(Some(0));
        }
        let withheld = values
            .len()
            .saturating_sub(self.limits.max_values_per_message);
        let values: Vec<&[u8]> = values
            .iter()
            .take(self.limits.max_values_per_message)
            .map(|value| value.as_slice())
            .collect();
        let sent_count = values.len();
        let datagram = encode_gossip_values_message(kind, &sender, &values)?;
        if !self.send(sender_socket, &datagram)? {
            return Ok(None);
        }
        self.report.values_withheld_by_cap += withheld;
        match kind {
            GossipValuesKind::PullResponse => self.report.pull_responses += 1,
            GossipValuesKind::PushMessage => self.report.push_messages += 1,
        }
        let received = self.recv(receiver_socket)?;
        if received != datagram {
            return Err(GossipCrdsError::LocalhostTransport(
                "received datagram differs from sent datagram",
            ));
        }
        let batch = receiver.table.admit_gossip_message_from(
            sender,
            &received,
            now_ms,
            BatchLimits::default(),
        )?;
        self.tally_batch(&batch);
        Ok(Some(sent_count))
    }
}

/// One pull direction over real loopback sockets. Returns
/// `Ok(false)` when the byte budget stops a send.
#[allow(clippy::too_many_arguments)]
fn localhost_pull(
    link: &mut LocalhostLink,
    requester: &mut HandshakeNode,
    responder: &mut HandshakeNode,
    requester_socket: &std::net::UdpSocket,
    responder_socket: &std::net::UdpSocket,
    now_ms: u64,
    caller_stale: &mut bool,
) -> Result<bool> {
    let (known, _truncated) = requester.identity_hashes(link.limits.max_filter_hashes);
    let datagram =
        encode_pull_request_datagram(&requester.identity, &requester.contact_info_value, &known)?;
    if !link.send(requester_socket, &datagram)? {
        return Ok(false);
    }
    link.report.pull_requests += 1;
    let received = link.recv(responder_socket)?;
    if received != datagram {
        return Err(GossipCrdsError::LocalhostTransport(
            "received pull request differs from sent datagram",
        ));
    }
    let request = parse_pull_request(&received)?;
    let caller_bytes = &received[received.len() - requester.contact_info_value.len()..];
    verify_any_crds_value_signature(caller_bytes, &request.caller)?;
    if !pull_caller_fresh(
        request.caller.data.wallclock(),
        now_ms,
        link.limits.pull_timeout_ms,
    ) {
        *caller_stale = true;
        return Ok(true);
    }
    let outcome = responder
        .table
        .admit(Some(requester.identity), caller_bytes, now_ms)?;
    link.tally_admission(outcome);
    let selection = responder.table.select_pull_response(
        &request.filter,
        request.caller.data.wallclock(),
        PullSelectionOptions {
            jitter_ms: link.limits.jitter_ms,
            timeout_ms: link.limits.pull_timeout_ms,
            max_total_bytes: PUSH_PULL_MAX_PAYLOAD_BYTES,
            exclude_unknown_owner: false,
        },
        now_ms,
    )?;
    let responder_identity = responder.identity;
    Ok(link
        .send_values(
            GossipValuesKind::PullResponse,
            responder_identity,
            responder_socket,
            requester_socket,
            selection.values,
            requester,
            now_ms,
        )?
        .is_some())
}

/// One push direction over real loopback sockets, honouring
/// the sender's prune state and already-sent dedup. Only
/// hashes actually sent are recorded in dedup.
#[allow(clippy::too_many_arguments)]
fn localhost_push(
    link: &mut LocalhostLink,
    sender: &mut HandshakeNode,
    receiver: &mut HandshakeNode,
    sender_socket: &std::net::UdpSocket,
    receiver_socket: &std::net::UdpSocket,
    dedup: &mut PushDedup,
    now_ms: u64,
) -> Result<bool> {
    let selection = sender.table.select_push_values(
        &receiver.identity,
        &sender.prune_state,
        dedup,
        PushSelectionOptions::default(),
        now_ms,
    );
    let selected_hashes = selection.identity_hashes.clone();
    let sender_identity = sender.identity;
    let sent = link.send_values(
        GossipValuesKind::PushMessage,
        sender_identity,
        sender_socket,
        receiver_socket,
        selection.values,
        receiver,
        now_ms,
    )?;
    match sent {
        Some(sent_count) => {
            dedup.record_many(selected_hashes.iter().take(sent_count));
            Ok(true)
        }
        None => Ok(false),
    }
}

fn bind_loopback() -> Result<(std::net::UdpSocket, SocketAddr)> {
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0))
        .map_err(|_| GossipCrdsError::LocalhostTransport("loopback bind failed"))?;
    let addr = socket
        .local_addr()
        .map_err(|_| GossipCrdsError::LocalhostTransport("loopback local_addr failed"))?;
    if !addr.ip().is_loopback() {
        return Err(GossipCrdsError::LocalhostTransport(
            "bound address is not loopback",
        ));
    }
    let timeout = std::time::Duration::from_millis(LOCALHOST_RECV_TIMEOUT_MS);
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| GossipCrdsError::LocalhostTransport("set_read_timeout failed"))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| GossipCrdsError::LocalhostTransport("set_write_timeout failed"))?;
    Ok((socket, addr))
}

/// Exact tallies of a localhost proof that also
/// delivered pre-signed prune datagrams over the same real
/// loopback UDP sockets. Prune datagrams/bytes are included
/// in `gossip.datagrams_sent`/`bytes_sent` (one shared byte
/// budget); the prune fields break out their outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalhostGossipPruneProofReport {
    pub gossip: LocalhostGossipProofReport,
    /// Prune datagrams actually sent and received over UDP
    /// (oversized or budget-stopped datagrams are not sent).
    pub prune_datagrams_delivered: usize,
    pub prune_applied: usize,
    /// Oversized, framing failure, wrong signer/destination
    /// for the direction, expiry, future-dating, bad
    /// signature, or quota: counted, never silently dropped.
    pub prune_rejected: usize,
    pub prune_origins_recorded: usize,
}

/// Run the feasible live proof: two nodes exchange pull and
/// push gossip as real UDP datagrams over 127.0.0.1 ephemeral
/// ports, bounded by `limits` (clamped exactly as the
/// in-memory simulation). Sockets are connected to each
/// other's exact loopback address (kernel source filtering),
/// received bytes must equal
/// sent bytes, and admission charges quotas to the sending
/// node's identity. Stops on convergence, no progress, round
/// cap, or byte budget. See [`LOCALHOST_GOSSIP_PROOF_LABEL`]
/// for what this does not prove.
pub fn run_localhost_gossip_proof(
    a: &mut HandshakeNode,
    b: &mut HandshakeNode,
    now_ms: u64,
    limits: HandshakeLimits,
) -> Result<LocalhostGossipProofReport> {
    Ok(run_localhost_gossip_proof_inner(a, b, now_ms, limits, &[], &[])?.gossip)
}

/// [`run_localhost_gossip_proof`] plus host-supplied
/// pre-signed prune datagrams delivered over the same real
/// loopback UDP sockets before round 1, so round-1 push
/// selection already honours suppression. A prune in
/// `prune_datagrams_to_a` must be signed by B and addressed
/// to A, and vice versa; anything else is counted rejected
/// and records nothing. The harness never signs. Prune
/// verification quota charges the sending node's identity
/// (transport attribution). Same honesty boundary as
/// [`LOCALHOST_GOSSIP_PROOF_LABEL`]: loopback only, no
/// devnet peer, no reference client.
pub fn run_localhost_gossip_proof_with_prunes(
    a: &mut HandshakeNode,
    b: &mut HandshakeNode,
    now_ms: u64,
    limits: HandshakeLimits,
    prune_datagrams_to_a: &[Vec<u8>],
    prune_datagrams_to_b: &[Vec<u8>],
) -> Result<LocalhostGossipPruneProofReport> {
    run_localhost_gossip_proof_inner(
        a,
        b,
        now_ms,
        limits,
        prune_datagrams_to_a,
        prune_datagrams_to_b,
    )
}

fn run_localhost_gossip_proof_inner(
    a: &mut HandshakeNode,
    b: &mut HandshakeNode,
    now_ms: u64,
    limits: HandshakeLimits,
    prune_datagrams_to_a: &[Vec<u8>],
    prune_datagrams_to_b: &[Vec<u8>],
) -> Result<LocalhostGossipPruneProofReport> {
    if a.identity == b.identity {
        return Err(GossipCrdsError::Sanitize(
            "handshake nodes share one identity",
        ));
    }
    let prune_total = prune_datagrams_to_a
        .len()
        .saturating_add(prune_datagrams_to_b.len());
    if prune_total > HARD_MAX_LIVE_PRUNE_DATAGRAMS {
        return Err(GossipCrdsError::BoundExceeded(
            "localhost prune datagram count exceeds local cap",
        ));
    }
    let limits = limits.clamped()?;
    let (a_socket, a_addr) = bind_loopback()?;
    let (b_socket, b_addr) = bind_loopback()?;
    if a_addr == b_addr {
        return Err(GossipCrdsError::LocalhostTransport(
            "loopback sockets share one address",
        ));
    }
    // Connect each socket to the peer's exact loopback
    // address: sends can only reach the peer, and inbound
    // datagrams from any other source are filtered by the
    // kernel before they can be admitted.
    a_socket
        .connect(b_addr)
        .map_err(|_| GossipCrdsError::LocalhostTransport("loopback connect failed"))?;
    b_socket
        .connect(a_addr)
        .map_err(|_| GossipCrdsError::LocalhostTransport("loopback connect failed"))?;
    let mut link = LocalhostLink {
        limits,
        report: LocalhostGossipProofReport {
            label: LOCALHOST_GOSSIP_PROOF_LABEL,
            a_addr,
            b_addr,
            rounds_run: 0,
            datagrams_sent: 0,
            datagrams_received: 0,
            bytes_sent: 0,
            bytes_received: 0,
            pull_requests: 0,
            pull_responses: 0,
            push_messages: 0,
            values_inserted: 0,
            values_replaced: 0,
            values_duplicate: 0,
            values_outdated: 0,
            values_rejected: 0,
            values_withheld_by_cap: 0,
            a_knows_b: false,
            b_knows_a: false,
            converged: false,
            stopped: HandshakeStopped::MaxRounds,
        },
        push_dedup_ab: PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
        push_dedup_ba: PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
    };
    // Prune delivery over the real sockets first, at
    // now_ms, charged to the same byte budget. Received
    // bytes must equal sent bytes, exactly as for pull/push.
    let mut prune_datagrams_delivered = 0usize;
    let mut prune_applied = 0usize;
    let mut prune_rejected = 0usize;
    let mut prune_origins_recorded = 0usize;
    let mut budget_stopped = false;
    let (a_identity, b_identity) = (a.identity, b.identity);
    for (datagrams, receiver, expected_signer, sender_socket, receiver_socket) in [
        (
            prune_datagrams_to_a,
            &mut *a,
            b_identity,
            &b_socket,
            &a_socket,
        ),
        (
            prune_datagrams_to_b,
            &mut *b,
            a_identity,
            &a_socket,
            &b_socket,
        ),
    ] {
        for datagram in datagrams {
            if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
                prune_rejected += 1;
                continue;
            }
            if !link.send(sender_socket, datagram)? {
                budget_stopped = true;
                break;
            }
            let received = link.recv(receiver_socket)?;
            if received != *datagram {
                return Err(GossipCrdsError::LocalhostTransport(
                    "received prune datagram differs from sent datagram",
                ));
            }
            prune_datagrams_delivered += 1;
            let direction_ok = parse_prune_message(&received)
                .map(|prune| {
                    prune.pubkey == expected_signer && prune.destination == receiver.identity
                })
                .unwrap_or(false);
            let outcome = if direction_ok {
                receiver.apply_prune_datagram_from(expected_signer, &received, now_ms)
            } else {
                Err(GossipCrdsError::Sanitize(
                    "prune signer/destination does not match direction",
                ))
            };
            match outcome {
                Ok(PruneApplyOutcome::Applied { origins_recorded }) => {
                    prune_applied += 1;
                    prune_origins_recorded += origins_recorded;
                }
                _ => prune_rejected += 1,
            }
        }
        if budget_stopped {
            break;
        }
    }
    if budget_stopped {
        link.report.stopped = HandshakeStopped::TotalByteBudget;
        link.report.a_knows_b = a.knows_peer(&b.identity, now_ms);
        link.report.b_knows_a = b.knows_peer(&a.identity, now_ms);
        link.report.converged = link.report.a_knows_b && link.report.b_knows_a;
        return Ok(LocalhostGossipPruneProofReport {
            gossip: link.report,
            prune_datagrams_delivered,
            prune_applied,
            prune_rejected,
            prune_origins_recorded,
        });
    }
    let mut caller_stale = false;
    for round in 1..=limits.max_rounds {
        link.report.rounds_run = round;
        let progress_before = link.report.values_inserted + link.report.values_replaced;
        let withheld_before = link.report.values_withheld_by_cap;
        let mut sent = localhost_pull(
            &mut link,
            a,
            b,
            &a_socket,
            &b_socket,
            now_ms,
            &mut caller_stale,
        )?;
        if sent {
            sent = localhost_pull(
                &mut link,
                b,
                a,
                &b_socket,
                &a_socket,
                now_ms,
                &mut caller_stale,
            )?;
        }
        if sent {
            let mut dedup = std::mem::replace(
                &mut link.push_dedup_ab,
                PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
            );
            sent = localhost_push(&mut link, a, b, &a_socket, &b_socket, &mut dedup, now_ms)?;
            link.push_dedup_ab = dedup;
        }
        if sent {
            let mut dedup = std::mem::replace(
                &mut link.push_dedup_ba,
                PushDedup::new(HARD_MAX_PUSH_DEDUP_HASHES),
            );
            sent = localhost_push(&mut link, b, a, &b_socket, &a_socket, &mut dedup, now_ms)?;
            link.push_dedup_ba = dedup;
        }
        link.report.a_knows_b = a.knows_peer(&b.identity, now_ms);
        link.report.b_knows_a = b.knows_peer(&a.identity, now_ms);
        link.report.converged = link.report.a_knows_b && link.report.b_knows_a;
        let withheld_this_round = link.report.values_withheld_by_cap > withheld_before;
        if link.report.converged && !withheld_this_round {
            link.report.stopped = HandshakeStopped::Converged;
            break;
        }
        if !sent {
            link.report.stopped = HandshakeStopped::TotalByteBudget;
            break;
        }
        let progress = link.report.values_inserted + link.report.values_replaced;
        if progress == progress_before && !withheld_this_round {
            link.report.stopped = if caller_stale {
                HandshakeStopped::CallerStale
            } else {
                HandshakeStopped::NoProgress
            };
            break;
        }
        if round == limits.max_rounds {
            link.report.stopped = HandshakeStopped::MaxRounds;
        }
    }
    Ok(LocalhostGossipPruneProofReport {
        gossip: link.report,
        prune_datagrams_delivered,
        prune_applied,
        prune_rejected,
        prune_origins_recorded,
    })
}

// ---------------------------------------------------------------------
// Stake-weighted active-set peer selection (local model)
// ---------------------------------------------------------------------
//
// Canonical shape (solana-gossip 2.3.12 `crds_gossip_push.rs`,
// docs.rs source text): push fanout 9, push active-set size
// fanout + 3, prune stake threshold 15% of the min(self,
// origin) stake, at least 2 ingress nodes before pruning.
// Canonical peer choice is a stake-weighted shuffle
// (`weighted_shuffle.rs`): indices sampled without
// replacement with probability proportional to weight, zero
// weights last. This section implements that distribution
// over the table's fresh/gated contact infos with three
// labelled local-policy additions canonical does not have in
// this form: ping-verified gating, equivocator exclusion,
// and a per-subnet cap. It is NOT Agave's stake-bucketed
// push active set (2.1 `push_active_set.rs`: 25 buckets by
// min(self, origin) stake, weight (min(bucket, k)+1)^2);
// exact bucket parity is part of the live seam below.
//
// Randomness: no RNG crate is in tree and none is hand-rolled
// here. The caller supplies a 32-byte seed that MUST come
// from a host CSPRNG and MUST rotate per active-set refresh;
// draws are SHA-256(seed || counter) with rejection sampling
// (no modulo bias). A predictable/reused seed lets an
// attacker precompute the set and target it, so an all-zero
// seed is rejected and seed handling is on the live seam.
// Stake is caller-supplied epoch stake from the bank/stake
// snapshot, never gossip-claimed stake: a value in CRDS
// cannot raise its owner's weight here.

/// Label for every selection result.
pub const STAKE_WEIGHTED_SELECTION_LABEL: &str = "stake-weighted gossip peer selection model only: \
    canonical weighted-shuffle distribution over fresh shred-gated contact infos with caller-supplied \
    epoch stake and host-CSPRNG seed, ping-verified/equivocator/subnet bounds are local policy, \
    not Agave stake-bucketed push active set, no peer contacted, not live-cluster proof";

/// Canonical push fanout (solana-gossip 2.3.12).
pub const GOSSIP_PUSH_FANOUT: usize = 9;
/// Canonical push active-set size: fanout + 3 (2.3.12).
pub const GOSSIP_PUSH_ACTIVE_SET_SIZE: usize = GOSSIP_PUSH_FANOUT + 3;
/// Canonical minimum distinct ingress nodes before pruning
/// an origin path (2.3.12 `CRDS_GOSSIP_PRUNE_MIN_INGRESS_NODES`).
pub const GOSSIP_PRUNE_MIN_INGRESS_NODES: usize = 2;
/// Hard cap on candidates considered in one selection.
pub const HARD_MAX_SELECTION_CANDIDATES: usize = 16_384;
/// Hard cap on peers returned in one selection.
pub const HARD_MAX_SELECTED_PEERS: usize = 256;

/// What still needs live proof before this selection can be
/// called live-ready. Until every item is met, selection is
/// a local model over caller-asserted inputs.
pub const LIVE_GOSSIP_PEER_SELECTION_SEAM: &[&str] = &[
    "epoch stake snapshot wired from the bank (caller-supplied here; gossip-claimed stake is never used)",
    "host CSPRNG seed generation and rotation per active-set refresh (seed is caller-supplied here; predictable seeds allow precomputation/targeting)",
    "ping/pong verification of selected sockets over non-loopback UDP (blocked in this VM; loopback proof only, see gossip_ping_pong::LIVE_GOSSIP_UDP_BLOCKER)",
    "entrypoint discovery and dial policy so selected peers are actually reachable, plus refresh/rotation timing under prune feedback",
    "differential proof vs a pinned reference client on a private cluster, including Agave stake-bucketed push active set if exact parity is required",
    "Vote CRDS and Flate2 EpochSlots handling, which live push/pull traffic carries and this tree still rejects/preserves raw",
];

/// One identity's epoch stake, from the caller's stake
/// snapshot. Duplicate identities keep the maximum stake,
/// mirroring `canonical_net::canonical_sort_stakes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStake {
    pub identity: [u8; 32],
    pub stake_lamports: u64,
}

/// Selection bounds. Defaults are the eclipse-resistant
/// posture: canonical active-set size, ping verification
/// required, zero-stake identities never fill the set, at
/// most 3 peers per subnet (/24 IPv4, /48 IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveSetOptions {
    pub size: usize,
    pub max_per_subnet: usize,
    pub allow_zero_stake_fill: bool,
    pub require_ping_verified: bool,
}

impl Default for ActiveSetOptions {
    fn default() -> Self {
        Self {
            size: GOSSIP_PUSH_ACTIVE_SET_SIZE,
            max_per_subnet: 3,
            allow_zero_stake_fill: false,
            require_ping_verified: true,
        }
    }
}

/// One selected peer with the exact inputs that chose it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedPeer {
    pub view: ContactInfoView,
    pub stake_lamports: u64,
}

/// Exact tallies of one selection. Nothing is silently
/// dropped: every fresh contact info is either selected or
/// counted under exactly one exclusion, and a shortfall
/// (fewer peers than `size`) is reported, never papered
/// over by relaxing a bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSetReport {
    pub label: &'static str,
    pub peers: Vec<SelectedPeer>,
    pub considered: usize,
    pub excluded_self: usize,
    pub excluded_no_socket: usize,
    pub excluded_unverified: usize,
    pub excluded_equivocating: usize,
    pub excluded_zero_stake: usize,
    pub skipped_subnet_cap: usize,
    pub eligible_stake_lamports: u128,
    pub selected_stake_lamports: u128,
}

impl ActiveSetReport {
    /// The push fanout: first [`GOSSIP_PUSH_FANOUT`] peers of
    /// the active set (fewer when the set itself is short).
    pub fn push_fanout(&self) -> &[SelectedPeer] {
        &self.peers[..self.peers.len().min(GOSSIP_PUSH_FANOUT)]
    }
    pub fn shortfall(&self, options: &ActiveSetOptions) -> usize {
        options.size.saturating_sub(self.peers.len())
    }
}

/// Canonical prune stake threshold: 15% of min(self, origin)
/// stake, rounded, at least 1 lamport (2.3.12
/// `prune_stake_threshold`). Integer arithmetic; matches the
/// pinned f64 form for every stake below 2^53 and stays exact
/// above it.
pub fn prune_stake_threshold_lamports(self_stake: u64, origin_stake: u64) -> u64 {
    let min_path = u128::from(self_stake.min(origin_stake));
    let threshold = (min_path * 15 + 50) / 100;
    u64::try_from(threshold).unwrap_or(u64::MAX).max(1)
}

/// Local-policy prune decision shaped on the canonical
/// constants: prune an origin path only when at least
/// [`GOSSIP_PRUNE_MIN_INGRESS_NODES`] distinct ingress peers
/// already deliver it and their combined stake reaches
/// [`prune_stake_threshold_lamports`]. A single low-stake
/// Sybil ingress can therefore never prune an honest origin
/// path. Duplicate ingress identities count once (max stake).
pub fn should_prune_origin(ingress: &[PeerStake], self_stake: u64, origin_stake: u64) -> bool {
    let mut by_identity: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for entry in ingress {
        let slot = by_identity.entry(entry.identity).or_insert(0);
        *slot = (*slot).max(entry.stake_lamports);
    }
    if by_identity.len() < GOSSIP_PRUNE_MIN_INGRESS_NODES {
        return false;
    }
    let combined: u128 = by_identity.values().map(|s| u128::from(*s)).sum();
    combined >= u128::from(prune_stake_threshold_lamports(self_stake, origin_stake))
}

struct WeightedOrder {
    seed: [u8; 32],
    counter: u64,
    remaining: Vec<(usize, u64)>,
    /// Running total weight, maintained per draw
    /// instead of re-summing every remaining weight.
    total_weight: u64,
    zero_weight: Vec<usize>,
    /// Cursor into `zero_weight` instead of
    /// `remove(0)` shifting the tail on every draw.
    zero_cursor: usize,
}

impl WeightedOrder {
    fn new(weights: &[u64], seed: &[u8; 32]) -> Self {
        let mut remaining = Vec::new();
        let mut zero_weight = Vec::new();
        for (index, weight) in weights.iter().enumerate() {
            if *weight == 0 {
                zero_weight.push(index);
            } else {
                remaining.push((index, *weight));
            }
        }
        // Zero-weight tail in deterministic seed-keyed order,
        // never input order an attacker can arrange.
        zero_weight.sort_by_key(|index| {
            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(seed);
            buf.extend_from_slice(b"zero-weight");
            buf.extend_from_slice(&(*index as u64).to_le_bytes());
            crate::hash::sha256(&buf)
        });
        let total_weight = remaining.iter().map(|(_, w)| *w).sum();
        Self {
            seed: *seed,
            counter: 0,
            remaining,
            total_weight,
            zero_weight,
            zero_cursor: 0,
        }
    }

    fn draw_below(&mut self, total: u64) -> u64 {
        debug_assert!(total > 0);
        // Rejection sampling: accepted range is a multiple of
        // total, so the draw is exactly uniform in [0, total).
        let limit = u64::MAX - (u64::MAX % total);
        loop {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&self.seed);
            buf.extend_from_slice(b"weighted-draw");
            buf.extend_from_slice(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let hash = crate::hash::sha256(&buf);
            let draw = u64::from_le_bytes(hash[..8].try_into().expect("8"));
            if draw < limit {
                return draw % total;
            }
        }
    }

    fn next_index(&mut self) -> Option<usize> {
        if self.remaining.is_empty() {
            let index = self.zero_weight.get(self.zero_cursor).copied()?;
            self.zero_cursor += 1;
            return Some(index);
        }
        let mut pick = self.draw_below(self.total_weight);
        let mut chosen = self.remaining.len() - 1;
        for (pos, (_, weight)) in self.remaining.iter().enumerate() {
            if pick < *weight {
                chosen = pos;
                break;
            }
            pick -= *weight;
        }
        let (index, weight) = self.remaining.remove(chosen);
        self.total_weight -= weight;
        Some(index)
    }
}

/// Full stake-weighted order of `weights`: sampling without
/// replacement, probability proportional to weight at each
/// step, zero weights last — the canonical `WeightedShuffle`
/// distribution. Deterministic for a given seed (tests and
/// replay); the seed must be host-CSPRNG output in live use.
/// Total weight must not exceed `u64::MAX` (canonical bound).
pub fn stake_weighted_order(weights: &[u64], seed: &[u8; 32]) -> Result<Vec<usize>> {
    if *seed == [0u8; 32] {
        return Err(GossipCrdsError::BoundExceeded(
            "zero selection seed (host CSPRNG seed required)",
        ));
    }
    if weights.len() > HARD_MAX_SELECTION_CANDIDATES {
        return Err(GossipCrdsError::BoundExceeded(
            "selection candidate cap exceeded",
        ));
    }
    let total: u128 = weights.iter().map(|w| u128::from(*w)).sum();
    if total > u128::from(u64::MAX) {
        return Err(GossipCrdsError::BoundExceeded(
            "total stake exceeds u64::MAX (canonical weighted-shuffle bound)",
        ));
    }
    let mut order = WeightedOrder::new(weights, seed);
    let mut out = Vec::with_capacity(weights.len());
    while let Some(index) = order.next_index() {
        out.push(index);
    }
    Ok(out)
}

fn subnet_key(addr: SocketAddr) -> (u8, [u8; 6]) {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let o = ip.octets();
            (4, [o[0], o[1], o[2], 0, 0, 0])
        }
        std::net::IpAddr::V6(ip) => {
            // IPv4-mapped IPv6 is the embedded IPv4
            // host; key it by that /24 so native and mapped
            // forms of one block share one subnet allowance
            // instead of doubling the per-subnet cap.
            if let Some(mapped) = ip.to_ipv4_mapped() {
                let o = mapped.octets();
                return (4, [o[0], o[1], o[2], 0, 0, 0]);
            }
            let o = ip.octets();
            (6, [o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
}

impl CrdsTableModel {
    /// Select the stake-weighted active set from fresh,
    /// shred-gate-passing contact infos at `now_ms`.
    ///
    /// Excluded, each counted in the report: self, no usable
    /// gossip socket, ping-unverified (when required; a
    /// missing verified set then fails closed), owners with
    /// equivocation evidence in this table, and zero-stake
    /// identities (unless `allow_zero_stake_fill`, in which
    /// case they only fill slots no staked peer took, in
    /// canonical zero-weight-last order). The per-subnet cap
    /// is applied while walking the weighted order and is
    /// never relaxed to fill the set: a shortfall is
    /// reported as a shortfall.
    pub fn select_stake_weighted_peers(
        &self,
        own_identity: &[u8; 32],
        stakes: &[PeerStake],
        ping_verified: Option<&BTreeSet<[u8; 32]>>,
        seed: &[u8; 32],
        options: ActiveSetOptions,
        now_ms: u64,
    ) -> Result<ActiveSetReport> {
        if options.size == 0 || options.size > HARD_MAX_SELECTED_PEERS {
            return Err(GossipCrdsError::BoundExceeded(
                "active set size outside local bounds",
            ));
        }
        if options.max_per_subnet == 0 {
            return Err(GossipCrdsError::BoundExceeded(
                "per-subnet cap must be at least 1",
            ));
        }
        if options.require_ping_verified && ping_verified.is_none() {
            return Err(GossipCrdsError::BoundExceeded(
                "ping verification required but no verified set supplied",
            ));
        }
        if stakes.len() > HARD_MAX_SELECTION_CANDIDATES {
            return Err(GossipCrdsError::BoundExceeded(
                "stake snapshot cap exceeded",
            ));
        }
        let mut stake_by_identity: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for entry in stakes {
            let slot = stake_by_identity.entry(entry.identity).or_insert(0);
            *slot = (*slot).max(entry.stake_lamports);
        }

        let views = self.contact_infos(now_ms);
        if views.len() > HARD_MAX_SELECTION_CANDIDATES {
            return Err(GossipCrdsError::BoundExceeded(
                "selection candidate cap exceeded",
            ));
        }
        let mut report = ActiveSetReport {
            label: STAKE_WEIGHTED_SELECTION_LABEL,
            peers: Vec::new(),
            considered: views.len(),
            excluded_self: 0,
            excluded_no_socket: 0,
            excluded_unverified: 0,
            excluded_equivocating: 0,
            excluded_zero_stake: 0,
            skipped_subnet_cap: 0,
            eligible_stake_lamports: 0,
            selected_stake_lamports: 0,
        };
        let mut candidates: Vec<SelectedPeer> = Vec::new();
        for view in views {
            if view.owner == *own_identity {
                report.excluded_self += 1;
                continue;
            }
            if view.gossip_socket.is_none() {
                report.excluded_no_socket += 1;
                continue;
            }
            if self.has_equivocation(&view.owner) {
                report.excluded_equivocating += 1;
                continue;
            }
            if options.require_ping_verified
                && !ping_verified.is_some_and(|set| set.contains(&view.owner))
            {
                report.excluded_unverified += 1;
                continue;
            }
            let stake = stake_by_identity.get(&view.owner).copied().unwrap_or(0);
            if stake == 0 && !options.allow_zero_stake_fill {
                report.excluded_zero_stake += 1;
                continue;
            }
            report.eligible_stake_lamports += u128::from(stake);
            candidates.push(SelectedPeer {
                view,
                stake_lamports: stake,
            });
        }
        if report.eligible_stake_lamports > u128::from(u64::MAX) {
            return Err(GossipCrdsError::BoundExceeded(
                "total stake exceeds u64::MAX (canonical weighted-shuffle bound)",
            ));
        }
        let weights: Vec<u64> = candidates.iter().map(|c| c.stake_lamports).collect();
        // Draw lazily until the set fills (or
        // candidates exhaust under the subnet cap) instead
        // of ordering every candidate: with thousands of
        // candidates and a 12-peer active set, full ordering
        // was quadratic work a selection request could force.
        // Draw sequence is identical to the full order's
        // prefix, so selection results do not change.
        if *seed == [0u8; 32] {
            return Err(GossipCrdsError::BoundExceeded(
                "zero selection seed (host CSPRNG seed required)",
            ));
        }
        let mut order = WeightedOrder::new(&weights, seed);
        let mut per_subnet: BTreeMap<(u8, [u8; 6]), usize> = BTreeMap::new();
        while report.peers.len() < options.size {
            let Some(index) = order.next_index() else {
                break;
            };
            let candidate = candidates[index];
            let socket = candidate.view.gossip_socket.expect("socket checked above");
            let key = subnet_key(socket);
            let count = per_subnet.entry(key).or_insert(0);
            if *count >= options.max_per_subnet {
                report.skipped_subnet_cap += 1;
                continue;
            }
            *count += 1;
            report.selected_stake_lamports += u128::from(candidate.stake_lamports);
            report.peers.push(candidate);
        }
        Ok(report)
    }
}
