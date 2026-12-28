//! Solana Hypercore own-validator core.
//! Deterministic types, scheduler, state, and simple execution semantics.
//! Not an Agave or Firedancer fork or clone; those clients are external oracles only.

#![forbid(unsafe_code)]
#![allow(
    clippy::manual_clamp,
    clippy::type_complexity,
    clippy::too_many_arguments,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default,
    dead_code
)]

pub mod access;
pub mod admission_control;
pub mod alt_program;
pub mod auth;
pub mod auth_batch;
pub mod bank_accounts;
pub mod blockhash_nonce;
pub mod canonical_framing;
pub mod canonical_net;
pub mod certificate_race;
pub mod cluster;
pub mod compute_budget;
pub mod consensus_model;
pub mod consensus_runtime;
pub mod contribution;
pub mod cost_per_cu;
pub mod devnet_join_gate;
pub mod diff_compression;
pub mod encode;
pub mod entry_decode;
pub mod erasure;
pub mod exec;
pub mod fairness_metrics;
pub mod gossip_crds;
pub mod gossip_ping_pong;
pub mod greedy;
pub mod hash;
pub mod identity_workflow;
pub mod invariants;
pub mod key_isolation;
pub mod keyguard;
pub mod memo_program;
pub mod metadata;
pub mod native_programs;
pub mod net_runtime;
pub mod operator_autopilot;
pub mod operator_cost;
pub mod operator_status;
pub mod persist;
pub mod persist_compact;
pub mod pipeline;
pub mod prefetch;
pub mod rent_sysvar;
pub mod repair_service;
pub mod replay_certificate;
pub mod replay_contribution_ledger;
pub mod replay_cost;
pub mod rpc_service;
pub mod sbpf;
pub mod sched_compare;
pub mod scheduler;
pub mod scheduler_adaptive;
pub mod shred_ingest;
pub mod small_operator;
pub mod snapshot_bootstrap;
pub mod snapshot_sync;
pub mod stake_program;
pub mod stake_workflow;
pub mod state;
pub mod state_fabric;
pub mod system_program;
pub mod token_program;
pub mod tpu_service;
pub mod types;
pub mod udp_ingest;
pub mod validator_runtime;
pub mod vote_observe;
pub mod vote_program;
pub mod votor_safety_twin;
pub mod wire;
pub mod wire_v1;
pub mod ws_service;
