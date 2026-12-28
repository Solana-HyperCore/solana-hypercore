//! Differential oracle fixtures, mainnet census, devnet read/replay,
//! and PQ cost study for Hypercore.

#![forbid(unsafe_code)]
#![allow(
    clippy::manual_clamp,
    clippy::type_complexity,
    clippy::too_many_arguments,
    clippy::vec_init_then_push,
    clippy::redundant_locals,
    clippy::field_reassign_with_default,
    dead_code
)]

pub mod agave_diff;
pub mod block_bundle;
pub mod block_export;
pub mod block_reconstruct;
pub mod block_replay;
pub mod census;
pub mod compare;
pub mod devnet;
pub mod devnet_accounts;
pub mod devnet_observer;
pub mod differential;
pub mod fixture;
pub mod must_match;
#[cfg(feature = "pq")]
pub mod pq;
#[cfg(feature = "pq")]
pub mod pq_auth;
#[cfg(feature = "pq")]
pub mod pq_envelope;
#[cfg(feature = "pq")]
pub mod pq_hardening;
#[cfg(feature = "pq")]
pub mod pq_kat;
pub mod prestate_cache;
pub mod program_cache;
pub mod replay_ladder;
pub mod sbpf_devnet;
pub mod sbpf_pipeline;
pub mod wire_fixture;
