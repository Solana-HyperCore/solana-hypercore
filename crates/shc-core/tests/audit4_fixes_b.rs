#![allow(dead_code)]
//! Regression tests for (networking/consensus/RPC/TPU/WS).
use std::net::{IpAddr, SocketAddr};

use shc_core::canonical_net::*;
use shc_core::cluster::*;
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

fn root_v2(accounts: &[(AccountId, u64, u64)]) -> StateRoot {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"shc-cluster-sim-root-v2");
    buf.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
    for (account, balance, version) in accounts {
        buf.extend_from_slice(account);
        buf.extend_from_slice(&balance.to_le_bytes());
        buf.extend_from_slice(&version.to_le_bytes());
    }
    shc_core::hash::sha256(&buf)
}

#[test]
fn b4_01_02_forged_diff_rejected_valid_diff_applies() {
    let (a, b) = (sim_account(1), sim_account(2));
    let mut node = NodeProcess::new(1, vec![(a, 100), (b, 0)]).unwrap();
    let genesis_root = node.root();
    let tx = sim_tx(1, a, b, 10).id;
    // Balance creation with a self-consistent-looking claim.
    let forged = StateDiffMessage {
        batch_id: 0,
        producer: 0,
        tx_ids: vec![tx],
        committed_tx_ids: vec![tx],
        failed_tx_ids: vec![],
        duplicate_tx_ids: vec![],
        writes: vec![AccountWrite {
            account: a,
            balance: 1_000_000,
            version: 1,
        }],
        root_after: root_v2(&[(a, 1_000_000, 1), (b, 0, 0)]),
    };
    node.deliver_diff(forged);
    assert_eq!(node.next_batch(), 0, "forged diff must not advance");
    assert_eq!(node.root(), genesis_root);
    // Conserving valid diff applies.
    let mut writes = vec![
        AccountWrite {
            account: a,
            balance: 90,
            version: 1,
        },
        AccountWrite {
            account: b,
            balance: 10,
            version: 1,
        },
    ];
    writes.sort_by_key(|w| w.account);
    let root_after = root_v2(&[(a, 90, 1), (b, 10, 1)]);
    let valid = StateDiffMessage {
        batch_id: 0,
        producer: 0,
        tx_ids: vec![tx],
        committed_tx_ids: vec![tx],
        failed_tx_ids: vec![],
        duplicate_tx_ids: vec![],
        writes,
        root_after,
    };
    assert_eq!(node.deliver_diff(valid), DeliveryOutcome::Applied);
    assert_eq!(node.next_batch(), 1);
    assert_eq!(node.root(), root_after);
}

#[test]
fn b4_03_ws_forged_requeue_rejected() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("client", 0).unwrap();
    let _sub = svc
        .subscribe(session, SubscriptionRequest::Slot, 0)
        .unwrap();
    svc.publish_slot(
        SlotEvent {
            slot: 10,
            parent: 9,
            root: 5,
        },
        1,
    )
    .unwrap();
    let messages = svc.poll(session, 10).unwrap();
    assert_eq!(messages.len(), 1);
    // Forged copy with zeroed lease and lied byte_len.
    let mut forged = messages.clone();
    forged[0].lease_id = 0;
    forged[0].byte_len = 1;
    assert_eq!(svc.requeue_front(session, forged), 0);
    assert_eq!(svc.queued_messages(session), Some(0));
    // Genuine lease requeues once; second attempt fails.
    assert_eq!(svc.requeue_front(session, messages.clone()), 1);
    assert_eq!(svc.requeue_front(session, messages), 0);
}

#[test]
fn b4_04_24_rpc_truncation_and_sig_verify() {
    let snapshot = ChainSnapshot {
        slot: 100,
        confirmed_slot: 99,
        finalized_slot: 98,
        block_height: 90,
        confirmed_block_height: 89,
        finalized_block_height: 88,
        latest_blockhash: [7u8; 32],
        last_valid_block_height: 240,
        core_version: "é".repeat(200),
        feature_set: None,
        healthy: true,
        health_detail: Some("é".repeat(600)),
    };
    let mut svc = RpcService::new(snapshot, RpcConfig::default()).unwrap();
    let resp = svc.handle_str(r#"{"jsonrpc":"2.0","id":1,"method":"getVersion"}"#);
    assert!(JsonValue::parse(&resp).is_ok(), "{resp}");
    let encoded = shc_core::rpc_service::base64_encode(&wire_tx(9));
    let resp = svc.handle_str(&format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"simulateTransaction","params":["{encoded}",{{"encoding":"base64","sigVerify":true}}]}}"#
    ));
    assert!(resp.contains("sigVerify"), "{resp}");
    let resp = svc.handle_str(&format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"simulateTransaction","params":["{encoded}",{{"encoding":"base64","sigVerify":"yes"}}]}}"#
    ));
    assert!(resp.contains("error"), "{resp}");
}

#[test]
fn b4_05_public_ip_mapped_and_special() {
    for ip in [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "100.64.0.1",
        "198.18.0.1",
        "240.0.0.1",
        "2001:db8::1",
    ] {
        assert!(!is_public_ip(ip.parse::<IpAddr>().unwrap()), "{ip}");
    }
    assert!(is_public_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
    assert!(is_public_ip(
        "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
    ));
}

#[test]
fn b4_07_31_41_tpu_same_signature_different_wire() {
    let mut queue = TpuQueue::new(TpuConfig::default()).unwrap();
    let wire1 = wire_tx(1);
    let mut wire2 = wire1.clone();
    wire2[80] ^= 0xff; // same first signature, different wire
    assert!(matches!(
        queue.ingest("a", &wire1, 1, None, 0),
        shc_core::tpu_service::IngestOutcome::Accepted { .. }
    ));
    assert!(matches!(
        queue.ingest("a", &wire1, 1, None, 0),
        shc_core::tpu_service::IngestOutcome::Duplicate
    ));
    assert!(
        matches!(
            queue.ingest("a", &wire2, 1, None, 0),
            shc_core::tpu_service::IngestOutcome::Accepted { .. }
        ),
        "conflicting wire must not be censored by first signature"
    );
    assert_eq!(queue.metrics().signature_conflicts, 1);
    let drained = queue.drain_batch(10);
    assert_eq!(drained.len(), 2);
    assert_eq!(queue.requeue(drained), 2);
    assert_eq!(queue.metrics().requeued, 2);
}

#[test]
fn b4_13_quic_anonymous_stake_not_staked_tier() {
    let mut config = QuicBoundaryConfig::new(QuicEndpointKind::Tpu);
    config.require_staked_identity = false;
    let request = QuicAdmissionRequest {
        source: SocketAddr::from(([203, 0, 113, 7], 9000)),
        peer: None,
        stake: 1_000_000,
    };
    match evaluate_quic_admission(&config, &request, 0, false) {
        QuicAdmissionVerdict::WouldAdmit { stake_tier, .. } => {
            assert_eq!(stake_tier, QuicStakeTier::Unstaked);
        }
        other => panic!("unexpected verdict {other:?}"),
    }
}

#[test]
fn b4_21_38_consensus_bounds() {
    assert!(shc_core::vote_observe::stake_needed_for_percent(100, 100, 101) > 0);
    assert_eq!(
        shc_core::vote_observe::stake_needed_for_percent(0, 0, 50),
        u128::MAX
    );
    let weights = vec![1u64; 100_001];
    assert!(
        shc_core::consensus_model::sample_weighted_index_rejection(
            &weights,
            &mut std::iter::repeat(0u64)
        )
        .is_none()
    );
}

#[test]
fn b4_25_26_33_34_ws_exact_suppression_and_clock() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("client", 0).unwrap();
    let account = [3u8; 32];
    let _sub = svc
        .subscribe(
            session,
            SubscriptionRequest::Account {
                pubkey: account,
                commitment: shc_core::ws_service::Commitment::Confirmed,
                encoding: AccountEncoding::Base64,
            },
            0,
        )
        .unwrap();
    let event = |rent_epoch: u64| AccountEvent {
        account,
        slot: 10,
        write_version: 1,
        commitment: shc_core::ws_service::Commitment::Confirmed,
        state: AccountState {
            lamports: 42,
            owner: [5u8; 32],
            executable: false,
            rent_epoch,
            data: vec![1],
        },
    };
    let report = svc.publish_account(&event(7), 1).unwrap();
    assert_eq!(report.enqueued, 1);
    let _ = svc.poll(session, 10).unwrap();
    // Same key, different rent_epoch: conflicting, suppressed as stale.
    let report = svc.publish_account(&event(8), 2).unwrap();
    assert_eq!(report.stale_suppressed, 1);
    // Bad far-future call for unknown session does not poison clock.
    assert!(svc.note_activity(SessionId(999_999), u64::MAX / 2).is_err());
    assert!(svc.note_activity(session, 3).is_ok());
}

#[test]
fn b4_35_ancestor_hashes_validation() {
    let response = AncestorHashesResponse::Hashes(vec![(900, [1u8; 32]), (900, [2u8; 32])]);
    assert!(validate_ancestor_hashes_for_request(&response, 1000).is_err());
    let response = AncestorHashesResponse::Hashes(vec![(900, [0u8; 32])]);
    assert!(validate_ancestor_hashes_for_request(&response, 1000).is_err());
    let response = AncestorHashesResponse::Hashes(vec![(900, [1u8; 32]), (899, [2u8; 32])]);
    assert!(validate_ancestor_hashes_for_request(&response, 1000).is_ok());
    assert!(validate_ancestor_hashes_for_request(&response, 850).is_err());
}
