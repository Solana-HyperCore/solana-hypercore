#![allow(dead_code)]
//! Regression tests for (networking/RPC/TPU/WS/repair).
use std::net::SocketAddr;
use std::sync::Arc;

use shc_core::auth::sign_message;
use shc_core::canonical_net::*;
use shc_core::gossip_crds::{CrdsTableModel, HARD_MAX_TABLE_BYTES, TableConfig};
use shc_core::repair_service::*;
use shc_core::rpc_service::*;
use shc_core::tpu_service::*;
use shc_core::udp_ingest::*;
use shc_core::ws_service::*;

fn wire_tx(seed: u8) -> Vec<u8> {
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[seed; 64]);
    wire.extend_from_slice(&[1, 0, 1]);
    wire.push(2);
    wire.extend_from_slice(&[seed.wrapping_add(1); 32]);
    wire.extend_from_slice(&[seed.wrapping_add(2); 32]);
    wire.extend_from_slice(&[7u8; 32]);
    wire.extend_from_slice(&[1, 1, 1, 0, 0]);
    wire
}

fn snapshot() -> ChainSnapshot {
    ChainSnapshot {
        slot: 100,
        confirmed_slot: 99,
        finalized_slot: 98,
        block_height: 90,
        confirmed_block_height: 89,
        finalized_block_height: 88,
        latest_blockhash: [7u8; 32],
        last_valid_block_height: 240,
        core_version: "hypercore-test".into(),
        feature_set: None,
        healthy: true,
        health_detail: None,
    }
}

#[test]
fn b3_36_rpc_commitment_slots_and_min_context() {
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    for (commitment, slot) in [("processed", 100), ("confirmed", 99), ("finalized", 98)] {
        let resp = svc.handle_str(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{{"commitment":"{commitment}"}}]}}"#
        ));
        let value = JsonValue::parse(&resp).unwrap();
        assert_eq!(
            value.get("result").and_then(JsonValue::as_u64),
            Some(slot),
            "{commitment}"
        );
    }
    // minContextSlot 99 is met for processed, not finalized.
    let resp = svc.handle_str(
        r#"{"jsonrpc":"2.0","id":2,"method":"getSlot","params":[{"commitment":"finalized","minContextSlot":99}]}"#,
    );
    assert!(resp.contains("-32016"), "{resp}");
}

#[test]
fn b3_37_38_rpc_cost_dup_keys_number_injection_wire() {
    // Duplicate keys rejected; raw number injection neutralised.
    assert!(JsonValue::parse(r#"{"a":1,"a":2}"#).is_err());
    assert_eq!(
        JsonValue::Number("1,\"x\":2".into()).to_json_string(),
        "null"
    );
    // Batch simulate cost budget: 3 simulates = 48 > 32.
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    let encoded = shc_core::rpc_service::base64_encode(&wire_tx(9));
    let one = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"simulateTransaction","params":["{encoded}",{{"encoding":"base64"}}]}}"#
    );
    let resp = svc.handle_str(&format!("[{one},{one},{one}]"));
    assert!(resp.contains("cost budget"), "{resp}");
    // Wire: zero instructions, duplicate keys, readonly payer, trailing.
    let mut zero_ix = wire_tx(1);
    zero_ix.truncate(zero_ix.len() - 4);
    *zero_ix.last_mut().unwrap() = 0;
    assert!(shc_core::rpc_service::validate_wire_tx(&zero_ix).is_err());
    let mut dup = wire_tx(1);
    let key = dup[69..101].to_vec();
    dup[101..133].copy_from_slice(&key);
    assert!(shc_core::rpc_service::validate_wire_tx(&dup).is_err());
    let mut readonly_payer = wire_tx(1);
    readonly_payer[66] = 1;
    assert!(shc_core::rpc_service::validate_wire_tx(&readonly_payer).is_err());
    let mut trailing = wire_tx(1);
    trailing.push(0);
    assert!(shc_core::rpc_service::validate_wire_tx(&trailing).is_err());
    assert!(shc_core::rpc_service::validate_wire_tx(&wire_tx(1)).is_ok());
}

#[test]
fn b3_44_tpu_priority_clamped_and_source_not_evicted() {
    let config = TpuConfig {
        max_sources: 1,
        ..TpuConfig::default()
    };
    let mut queue = TpuQueue::new(config).unwrap();
    assert!(matches!(
        queue.ingest("a", &wire_tx(1), u64::MAX, None, 0),
        shc_core::tpu_service::IngestOutcome::Accepted { .. }
    ));
    assert_eq!(queue.peek_next().unwrap().priority, config.max_priority);
    assert!(matches!(
        queue.ingest("b", &wire_tx(2), 1, None, 1),
        shc_core::tpu_service::IngestOutcome::RateLimited { .. }
    ));
}

#[test]
fn b3_41_42_ws_per_client_json_len_requeue_unsubscribe_purge() {
    let config = WsConfig {
        max_sessions_per_client: 1,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(config).unwrap();
    let a = svc.connect("client", 0).unwrap();
    assert!(svc.connect("client", 0).is_err());
    let sub = svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    svc.publish_slot(
        SlotEvent {
            slot: 10,
            parent: 9,
            root: 5,
        },
        1,
    )
    .unwrap();
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0].byte_len,
        messages[0].to_json().len(),
        "arithmetic json_len must be exact"
    );
    // Requeue after write failure, then unsubscribe purges it.
    assert_eq!(svc.requeue_front(a, messages), 1);
    assert!(svc.unsubscribe(a, sub));
    assert_eq!(svc.queued_messages(a), Some(0));
    // Account notification length exactness (base64 + base58).
    for encoding in [AccountEncoding::Base64, AccountEncoding::Base58] {
        let notification = Notification::Account {
            account: [3u8; 32],
            slot: 123,
            write_version: 4,
            commitment: shc_core::ws_service::Commitment::Confirmed,
            encoding,
            state: Arc::new(AccountState {
                lamports: 42,
                owner: [5u8; 32],
                executable: true,
                rent_epoch: 7,
                data: vec![9u8; 100],
            }),
        };
        assert_eq!(notification.json_len(77), notification.to_json(77).len());
    }
}

#[test]
fn b3_29_31_repair_highest_cap_and_private_endpoint() {
    let config = RepairConfig {
        max_highest_known: 2,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(config).unwrap();
    // Private endpoint peer is never selected by default.
    svc.upsert_peer(
        PeerInfo {
            id: [1u8; 32],
            stake: 1_000,
            endpoint: Some(SocketAddr::from(([127, 0, 0, 1], 8000))),
            shred_version: 0,
        },
        0,
    );
    svc.want_highest(100, 0);
    assert!(svc.tick(0).dispatches.is_empty());
    // Public peers fulfil highest for 3 slots; cap keeps 2.
    svc.upsert_peer(
        PeerInfo {
            id: [2u8; 32],
            stake: 1_000,
            endpoint: Some(SocketAddr::from(([93, 184, 216, 34], 8000))),
            shred_version: 0,
        },
        0,
    );
    for slot in [100u64, 101, 102] {
        svc.want_highest(slot, 0);
        let outcome = svc.tick(slot);
        for dispatch in outcome.dispatches {
            if dispatch.key == (RepairKey::HighestWindowIndex { slot }) {
                svc.on_shred_response(&dispatch.peer, dispatch.nonce, slot, 3, slot);
            }
        }
    }
    let retained = [100u64, 101, 102]
        .iter()
        .filter(|slot| svc.highest_known(**slot).is_some())
        .count();
    assert!(retained <= 2, "highest_known capped, retained {retained}");
}

#[test]
fn b3_47_udp_port_rotation_and_invalid_dedup() {
    let mut rx = UdpIngestReceiver::new(UdpIngestConfig {
        per_source_rate_per_sec: 1,
        per_source_burst: 1,
        ..UdpIngestConfig::default()
    })
    .unwrap();
    // Gossip ping framing from existing tests: discriminant 4 + token hash etc.
    // Use an invalid datagram first: it must not enter dedup.
    let src1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let src2: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let invalid = [0xffu8; 10];
    let (outcome, _) = rx.process_datagram(&invalid, src1, 0);
    assert!(matches!(
        outcome,
        shc_core::udp_ingest::IngestOutcome::Invalid(_)
    ));
    // Same IP, different port: same bucket, rate limited (burst spent).
    let (outcome, _) = rx.process_datagram(&invalid, src2, 0);
    assert_eq!(
        outcome,
        shc_core::udp_ingest::IngestOutcome::RateLimitedSource
    );
}

#[test]
fn b3_15_gossip_config_clamps() {
    let table = CrdsTableModel::new(TableConfig {
        max_entries: 0,
        max_total_bytes: usize::MAX,
        max_age_ms: u64::MAX,
        max_future_ms: u64::MAX,
        ..TableConfig::default()
    });
    assert_eq!(table.config().max_entries, 1);
    assert_eq!(table.config().max_total_bytes, HARD_MAX_TABLE_BYTES);
    assert!(table.config().max_age_ms <= 300_000);
    assert!(table.config().max_future_ms <= 60_000);
    assert_eq!(table.total_bytes(), 0);
}

#[test]
fn b3_34_repair_replay_cache_and_pong_binding() {
    let me = [8u8; 32];
    let now = 1_700_000_000_000u64;
    let seed = [3u8; 32];
    let (_, sender) = sign_message(&seed, b"probe");
    let request = CanonicalRepairRequest::WindowIndex {
        header: RepairRequestHeader {
            signature: [0u8; 64],
            sender,
            recipient: me,
            timestamp_ms: now,
            nonce: 42,
        },
        slot: 100,
        shred_index: 5,
    };
    let mut datagram = encode_canonical_repair_request(&request);
    let signable = repair_signable_bytes(&datagram).unwrap();
    let (signature, _) = sign_message(&seed, &signable);
    datagram[4..68].copy_from_slice(&signature);
    let decoded = decode_canonical_repair_request(&datagram).unwrap();
    let mut cache = RepairReplayCache::new();
    cache
        .verify_and_record(&datagram, &decoded, &me, now)
        .unwrap();
    assert!(
        cache
            .verify_and_record(&datagram, &decoded, &me, now)
            .is_err(),
        "replay rejected"
    );
    // Pong bound to expected peer/hash.
    let hash = [6u8; 32];
    let (signature, from) = sign_message(&[4u8; 32], &hash);
    let pong = CanonicalRepairRequest::Pong {
        from,
        hash,
        signature,
    };
    assert!(verify_pong_expected(&pong, &from, &hash).is_ok());
    assert!(verify_pong_expected(&pong, &[9u8; 32], &hash).is_err());
    assert!(verify_pong_expected(&pong, &from, &[7u8; 32]).is_err());
}
