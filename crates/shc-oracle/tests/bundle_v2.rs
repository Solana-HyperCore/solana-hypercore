#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Bundle format v2: oversized Solana v1 transactions (up to 4,096
//! wire bytes) represented in full, v1 bundles still readable, and an
//! integrity hash that detects tampering which does not recompute it.
//!
//! Every bundle and transaction here is SYNTHETIC, built by hand and
//! labelled synthetic. The large transactions are v1-shaped only in
//! their first byte (0x81) and size; classification does not parse v1
//! bodies, and nothing here is mainnet data or evidence about a chain.

use shc_oracle::block_bundle::{
    BUNDLE_FORMAT_V1, BUNDLE_FORMAT_V2, BlockBundle, BlockTx, MAX_LINE_BYTES_V2, MAX_TX_BYTES,
    MAX_TX_BYTES_V2, OutcomeStatus, TxOutcome, UncoveredKind, bundle_format_version,
    bundle_integrity_hash, classify_block, classify_tx, encode_hex, parse_block_bundle,
    parse_block_bundle_versioned, serialize_block_bundle, serialize_block_bundle_v2,
};
use shc_oracle::block_export::{ExportConfig, OversizedTxPolicy, parse_get_block_response};

/// Deterministic synthetic v1-shaped wire bytes of exactly `len`:
/// version byte 0x81, then a fixed pattern so truncation, reordering,
/// or a flipped byte anywhere is visible in comparisons.
fn synthetic_v1_wire(len: usize) -> Vec<u8> {
    assert!(len >= 1);
    let mut wire = vec![0x81u8];
    while wire.len() < len {
        let i = wire.len();
        wire.push(((i * 31 + 7) % 251) as u8);
    }
    wire
}

fn tx(wire_bytes: Vec<u8>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(5_000),
            compute_units: None,
        }),
    }
}

/// Synthetic bundle: one small tx, one maximal 4,096-byte v1 tx, and
/// a duplicate of the maximal tx (duplicate wire bytes keep their
/// positions, as in format v1).
fn synthetic_v2_bundle() -> BlockBundle {
    BlockBundle {
        name: "synthetic-v2-example".into(),
        cluster: "synthetic".into(),
        provenance: "synthetic-example".into(),
        slot: 123_456,
        parent_slot: Some(123_455),
        blockhash: Some([0xbb; 32]),
        lookups: vec![([0x7a; 32], vec![[0x02; 32]])],
        txs: vec![
            tx(vec![1, 2, 3]),
            tx(synthetic_v1_wire(MAX_TX_BYTES_V2)),
            tx(synthetic_v1_wire(MAX_TX_BYTES_V2)),
        ],
        expected_root: None,
    }
}

fn flip_hex_char(text: &str, needle: &str) -> String {
    let pos = text.find(needle).expect("needle present") + needle.len();
    let mut bytes = text.as_bytes().to_vec();
    bytes[pos] = if bytes[pos] == b'a' { b'b' } else { b'a' };
    String::from_utf8(bytes).expect("still utf8")
}

#[test]
fn v2_represents_maximal_v1_tx_without_truncation() {
    let bundle = synthetic_v2_bundle();
    assert_eq!(bundle_format_version(&bundle), BUNDLE_FORMAT_V2);

    let text = serialize_block_bundle(&bundle);
    assert!(text.starts_with("hypercore-block-bundle 2\n"), "{text:.80}");
    assert!(text.contains(&format!(
        "integrity {}\n",
        encode_hex(&bundle_integrity_hash(&bundle))
    )));
    // The full 4,096 bytes are on the tx line, twice (duplicate kept).
    let maximal_hex = encode_hex(&synthetic_v1_wire(MAX_TX_BYTES_V2));
    assert_eq!(maximal_hex.len(), 2 * MAX_TX_BYTES_V2);
    assert_eq!(text.matches(&maximal_hex).count(), 2);

    let (reparsed, version) = parse_block_bundle_versioned(&text).expect("v2 parses");
    assert_eq!(version, BUNDLE_FORMAT_V2);
    assert_eq!(reparsed, bundle);
    assert_eq!(reparsed.txs[1].wire_bytes.len(), MAX_TX_BYTES_V2);
    assert_eq!(
        reparsed.txs[1].wire_bytes,
        synthetic_v1_wire(MAX_TX_BYTES_V2)
    );
    // Canonical: serializing again is byte-identical.
    assert_eq!(serialize_block_bundle(&reparsed), text);
    println!(
        "synthetic v2 fixture: {} txs, serialized {} bytes",
        bundle.txs.len(),
        text.len()
    );
}

#[test]
fn v2_accepts_just_over_v1_cap_and_rejects_over_v2_cap() {
    for len in [MAX_TX_BYTES + 1, 2_422, MAX_TX_BYTES_V2] {
        let mut bundle = synthetic_v2_bundle();
        bundle.txs = vec![tx(synthetic_v1_wire(len))];
        let text = serialize_block_bundle(&bundle);
        let reparsed = parse_block_bundle(&text).expect("within v2 cap parses");
        assert_eq!(reparsed.txs[0].wire_bytes.len(), len);
    }
    // One byte over the v2 cap: rejected by name, never truncated,
    // even though the serializer computed a matching integrity hash.
    let mut bundle = synthetic_v2_bundle();
    bundle.txs = vec![tx(synthetic_v1_wire(MAX_TX_BYTES_V2 + 1))];
    let text = serialize_block_bundle(&bundle);
    let err = parse_block_bundle(&text).expect_err("over v2 cap must fail");
    assert!(err.contains("4097 bytes"), "{err}");
    assert!(err.contains("refusing to truncate"), "{err}");
}

#[test]
fn v1_bundles_still_read_and_round_trip_byte_identically() {
    // Hand-written v1 text, exactly as the original format emitted.
    let text = "hypercore-block-bundle 1\n\
                name synthetic-v1\n\
                cluster synthetic\n\
                provenance synthetic-example\n\
                slot 10\n\
                tx 0 010203 expect=committed fee=5000\n\
                tx 1 ff\n\
                end\n";
    let (bundle, version) = parse_block_bundle_versioned(text).expect("v1 parses");
    assert_eq!(version, BUNDLE_FORMAT_V1);
    assert_eq!(bundle_format_version(&bundle), BUNDLE_FORMAT_V1);
    assert_eq!(serialize_block_bundle(&bundle), text);

    // But a v1 bundle may not smuggle an oversized tx or an integrity
    // line past the old limits.
    let mut big = bundle.clone();
    big.txs[0].wire_bytes = synthetic_v1_wire(MAX_TX_BYTES + 1);
    let v2_text = serialize_block_bundle(&big);
    let downgraded = v2_text.replacen("hypercore-block-bundle 2", "hypercore-block-bundle 1", 1);
    let err = parse_block_bundle(&downgraded).expect_err("v1 header with big tx must fail");
    assert!(err.contains("1233 bytes"), "{err}");
    let with_integrity = text.replace(
        "end\n",
        &format!("integrity {}\nend\n", encode_hex(&[0u8; 32])),
    );
    let err = parse_block_bundle(&with_integrity).expect_err("integrity in v1 must fail");
    assert!(err.contains("only valid in bundle format 2"), "{err}");
}

#[test]
fn forced_v2_for_small_bundle_and_unknown_versions() {
    let (bundle, _) = parse_block_bundle_versioned(
        "hypercore-block-bundle 1\nname s\ncluster synthetic\n\
         provenance synthetic-example\nslot 1\ntx 0 0102\nend\n",
    )
    .expect("small v1 parses");
    let text = serialize_block_bundle_v2(&bundle);
    let (reparsed, version) = parse_block_bundle_versioned(&text).expect("forced v2 parses");
    assert_eq!(version, BUNDLE_FORMAT_V2);
    assert_eq!(reparsed, bundle);
    // Documented downgrade: the struct does not carry the version, so
    // minimal serialization of a small bundle is v1 again.
    assert!(serialize_block_bundle(&reparsed).starts_with("hypercore-block-bundle 1\n"));

    for bad in ["0", "3", "02", "v2"] {
        let text = format!("hypercore-block-bundle {bad}\nname s\n");
        let err = parse_block_bundle(&text).expect_err("unknown version must fail");
        assert!(err.starts_with("line 1:"), "{err}");
    }
}

#[test]
fn tampering_with_contents_breaks_the_integrity_hash() {
    let bundle = synthetic_v2_bundle();
    let text = serialize_block_bundle(&bundle);

    // Flip one hex digit inside the maximal tx, the fee, the slot,
    // the name, the blockhash, and a lookup address: each must be
    // caught by the integrity check, with the integrity line named.
    let cases = [
        flip_hex_char(&text, "tx 1 "),
        text.replace("fee=5000", "fee=5001"),
        text.replace("slot 123456", "slot 123457"),
        text.replace("synthetic-v2-example", "synthetic-v2-examplf"),
        flip_hex_char(&text, "blockhash "),
        flip_hex_char(&text, "lookup "),
        // Removing one of the duplicate txs (renumbering the rest)
        // and swapping tx order both change the hashed contents.
        {
            let mut fewer = bundle.clone();
            fewer.txs.remove(2);
            let fewer_text = serialize_block_bundle(&fewer);
            // Keep the original integrity line: contents no longer match it.
            let original_hash = encode_hex(&bundle_integrity_hash(&bundle));
            let fewer_hash = encode_hex(&bundle_integrity_hash(&fewer));
            fewer_text.replace(&fewer_hash, &original_hash)
        },
        {
            let mut swapped = bundle.clone();
            swapped.txs.swap(0, 1);
            let swapped_text = serialize_block_bundle(&swapped);
            let original_hash = encode_hex(&bundle_integrity_hash(&bundle));
            let swapped_hash = encode_hex(&bundle_integrity_hash(&swapped));
            swapped_text.replace(&swapped_hash, &original_hash)
        },
    ];
    for tampered in cases {
        assert_ne!(tampered, text);
        let err = parse_block_bundle(&tampered).expect_err("tampered bundle must fail");
        assert!(err.contains("integrity hash mismatch"), "{err}");
    }

    // Tampering with the declared hash itself is likewise caught.
    let err = parse_block_bundle(&flip_hex_char(&text, "integrity "))
        .expect_err("tampered hash must fail");
    assert!(err.contains("integrity hash mismatch"), "{err}");
}

#[test]
fn integrity_hash_is_tamper_evidence_not_authentication() {
    // Honest limit, pinned by test: an editor who recomputes the hash
    // produces a bundle that parses. The hash detects corruption and
    // naive edits; trust in contents still comes from the exporter.
    let mut bundle = synthetic_v2_bundle();
    bundle.txs[0].expected = Some(TxOutcome::status_only(OutcomeStatus::ExecutionFailed));
    let text = serialize_block_bundle(&bundle); // hash recomputed by serializer
    assert!(parse_block_bundle(&text).is_ok());
}

#[test]
fn truncated_v2_bundles_are_rejected() {
    let text = serialize_block_bundle(&synthetic_v2_bundle());
    let integrity_line_start = text.find("integrity ").expect("integrity present");
    let cases: Vec<String> = vec![
        // Cut mid-transaction hex.
        text[..text.len() / 2].to_string(),
        // Everything but the terminator.
        text.strip_suffix("end\n")
            .expect("ends with end")
            .to_string(),
        // Integrity and terminator both cut.
        text[..integrity_line_start].to_string(),
        // Terminator present, integrity line removed.
        format!("{}end\n", &text[..integrity_line_start]),
        // One hex digit cut from a tx line (odd length).
        {
            let mut cut = text.clone();
            let pos = cut.find("tx 1 ").expect("tx 1 present") + 5;
            cut.remove(pos);
            cut
        },
        // One whole hex byte cut from a tx line: parses structurally,
        // so the integrity hash is what must catch it.
        {
            let mut cut = text.clone();
            let pos = cut.find("tx 1 ").expect("tx 1 present") + 5;
            cut.drain(pos..pos + 2);
            cut
        },
        String::new(),
    ];
    for truncated in cases {
        assert!(
            parse_block_bundle(&truncated).is_err(),
            "truncated bundle must fail: {:.60}...",
            truncated
        );
    }
    // The missing-integrity case names the requirement.
    let no_integrity = format!("{}end\n", &text[..integrity_line_start]);
    let err = parse_block_bundle(&no_integrity).expect_err("must fail");
    assert!(err.contains("requires an 'integrity"), "{err}");
}

#[test]
fn duplicate_directives_and_indices_are_rejected() {
    let text = serialize_block_bundle(&synthetic_v2_bundle());
    let hash = encode_hex(&bundle_integrity_hash(&synthetic_v2_bundle()));

    // Duplicate integrity line.
    let dup = text.replace(
        &format!("integrity {hash}\n"),
        &format!("integrity {hash}\nintegrity {hash}\n"),
    );
    let err = parse_block_bundle(&dup).expect_err("duplicate integrity must fail");
    assert!(err.contains("duplicate 'integrity'"), "{err}");

    // Duplicate tx index (second tx renumbered to 0).
    let dup = text.replacen("tx 1 ", "tx 0 ", 1);
    let err = parse_block_bundle(&dup).expect_err("duplicate tx index must fail");
    assert!(err.contains("tx index must be 1"), "{err}");

    // Duplicate lookup table id, duplicate expect-root, content
    // after end.
    let dup = text.replacen(
        "lookup ",
        &format!(
            "lookup {} {}\nlookup ",
            encode_hex(&[0x7a; 32]),
            encode_hex(&[0x02; 32])
        ),
        1,
    );
    let err = parse_block_bundle(&dup).expect_err("duplicate lookup must fail");
    assert!(err.contains("duplicate lookup table"), "{err}");

    let root = encode_hex(&[0xcc; 32]);
    let dup = text.replace(
        "integrity ",
        &format!("expect-root {root}\nexpect-root {root}\nintegrity "),
    );
    let err = parse_block_bundle(&dup).expect_err("duplicate expect-root must fail");
    assert!(err.contains("duplicate 'expect-root'"), "{err}");

    let err =
        parse_block_bundle(&format!("{text}tx 3 00\n")).expect_err("content after end must fail");
    assert!(err.contains("after 'end'"), "{err}");

    // Duplicate wire bytes themselves are legitimate block content
    // and keep both positions (already covered by the fixture).
    let bundle = parse_block_bundle(&text).expect("fixture parses");
    assert_eq!(bundle.txs[1].wire_bytes, bundle.txs[2].wire_bytes);
    assert_eq!(bundle.txs.len(), 3);
}

#[test]
fn v2_line_cap_bounds_parser_work() {
    let text = serialize_block_bundle(&synthetic_v2_bundle());
    // A comment line after the header longer than the v2 cap.
    let long_comment = format!("#{}\n", "x".repeat(MAX_LINE_BYTES_V2));
    let bloated = text.replacen("name ", &format!("{long_comment}name "), 1);
    let err = parse_block_bundle(&bloated).expect_err("overlong line must fail");
    assert!(err.contains("line exceeds"), "{err}");
}

#[test]
fn oversized_v1_tx_classifies_as_unsupported_version_not_malformed() {
    let bundle = synthetic_v2_bundle();
    let coverage = classify_block(&bundle);
    assert_eq!(coverage.total, 3);
    assert_eq!(coverage.covered + coverage.uncovered, coverage.total);
    for index in [1, 2] {
        let reasons = &coverage.per_tx[index].reasons;
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert_eq!(reasons[0].kind, UncoveredKind::UnsupportedVersion);
        assert!(reasons[0].detail.contains("4096 bytes"), "{reasons:?}");
    }
    assert_eq!(
        coverage
            .reason_counts
            .get(&UncoveredKind::UnsupportedVersion),
        Some(&2)
    );

    // A small v1 tx is unsupported-version too; a large non-v1 tx is
    // malformed (legacy/v0 cannot exceed 1,232 bytes); over the v2
    // cap anything is malformed-oversized.
    let small_v1 = classify_tx(0, &synthetic_v1_wire(200), &[]);
    assert_eq!(small_v1.reasons[0].kind, UncoveredKind::UnsupportedVersion);
    let large_legacy = classify_tx(0, &vec![1u8; 2_000], &[]);
    assert_eq!(large_legacy.reasons[0].kind, UncoveredKind::MalformedWire);
    let huge_v1 = classify_tx(0, &synthetic_v1_wire(MAX_TX_BYTES_V2 + 1), &[]);
    assert_eq!(huge_v1.reasons[0].kind, UncoveredKind::MalformedWire);
}

/// Canonical base64 encoder for building synthetic getBlock bodies.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut acc = [0u8; 3];
        acc[..chunk.len()].copy_from_slice(chunk);
        let n = (u32::from(acc[0]) << 16) | (u32::from(acc[1]) << 8) | u32::from(acc[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn get_block_body(txs: &[Vec<u8>]) -> String {
    let entries: Vec<String> = txs
        .iter()
        .map(|wire| {
            format!(
                r#"{{"version":1,"meta":{{"err":null,"fee":5000}},"transaction":["{}","base64"]}}"#,
                base64_encode(wire)
            )
        })
        .collect();
    format!(
        r#"{{"result":{{"parentSlot":41,"transactions":[{}]}}}}"#,
        entries.join(",")
    )
}

#[test]
fn exporter_keeps_oversized_v1_tx_in_v2_bundle() {
    // Synthetic getBlock body: small tx, maximal v1 tx, small tx.
    let body = get_block_body(&[
        vec![1, 2, 3],
        synthetic_v1_wire(MAX_TX_BYTES_V2),
        vec![9, 9],
    ]);
    let mut config = ExportConfig::new("2026-01-01T00:00:00Z");
    config.name_prefix = "synthetic-export".into();
    let exported = parse_get_block_response(body.as_bytes(), 42, &config).expect("export succeeds");
    let p = &exported.provenance;
    assert_eq!(p.original_tx_count, 3);
    assert_eq!(p.exported_tx_count, 3);
    assert_eq!(p.skipped_oversized_count, 0);
    assert!(!p.incomplete);
    assert_eq!(p.bundle_format_version, BUNDLE_FORMAT_V2);
    assert_eq!(p.large_tx_count, 1);
    assert_eq!(
        p.integrity_hash_hex.as_deref(),
        Some(encode_hex(&bundle_integrity_hash(&exported.bundle)).as_str())
    );
    // Exact bytes, in block order, nothing truncated or renumbered.
    assert_eq!(
        exported.bundle.txs[1].wire_bytes,
        synthetic_v1_wire(MAX_TX_BYTES_V2)
    );

    // Bundle text carries the v2 header + integrity and parses back
    // to the same bundle; summary JSON names the format.
    let text = exported.to_bundle_text();
    assert!(text.contains("hypercore-block-bundle 2\n"));
    assert!(text.contains("# bundle-format: 2"));
    let (reparsed, version) = parse_block_bundle_versioned(&text).expect("exported v2 parses");
    assert_eq!(version, BUNDLE_FORMAT_V2);
    assert_eq!(reparsed, exported.bundle);
    let summary = exported.to_summary_json(3);
    assert!(
        summary.contains("\"bundle_format_version\": 2"),
        "{summary}"
    );
    assert!(summary.contains("\"large_tx_count\": 1"), "{summary}");
    assert!(summary.contains("\"integrity_hash_hex\": \""), "{summary}");
    println!(
        "synthetic exporter v2 fixture: bundle text {} bytes, summary {} bytes",
        text.len(),
        summary.len()
    );
}

#[test]
fn exporter_still_fails_or_skips_over_v2_cap() {
    let body = get_block_body(&[vec![1, 2, 3], synthetic_v1_wire(MAX_TX_BYTES_V2 + 1)]);
    let mut config = ExportConfig::new("2026-01-01T00:00:00Z");
    config.name_prefix = "synthetic-export".into();

    let err = parse_get_block_response(body.as_bytes(), 42, &config)
        .expect_err("over v2 cap fails by default");
    assert!(err.contains("tx 1"), "{err}");
    assert!(err.contains("4097 bytes"), "{err}");

    config.oversized_tx_policy = OversizedTxPolicy::SkipAndFlag;
    let exported =
        parse_get_block_response(body.as_bytes(), 42, &config).expect("skip-and-flag succeeds");
    assert_eq!(exported.provenance.skipped_oversized_count, 1);
    assert_eq!(exported.provenance.skipped_oversized_indices, vec![1]);
    assert!(exported.provenance.incomplete);
    // Only the small tx remains, so the incomplete bundle is v1.
    assert_eq!(exported.provenance.bundle_format_version, BUNDLE_FORMAT_V1);
    assert_eq!(exported.provenance.integrity_hash_hex, None);
    assert_eq!(exported.bundle.txs.len(), 1);
}
