use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sig_dsl_core::error::{parse_codes, semantic_codes, Stage};
use sig_dsl_core::human::{render_human, render_human_from_wire};
use sig_dsl_core::model::Document;
use sig_dsl_core::normalize::{content_digest, normalize_document, to_canonical_json};
use sig_dsl_core::read::{eval_read, parse_read};
use sig_dsl_core::receipt::{
    load_external_key_from_path, sign_receipt, verify_receipt, verify_receipt_wire, ReceiptError,
};
use sig_dsl_core::wire::{
    crc32_ieee, decode_sig_text, decode_wire, encode_sig_text, encode_wire, encoding_id, WireError,
};
use sig_dsl_core::{check_json, compile_json};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[derive(Deserialize)]
struct InvalidVectorFile {
    vectors: Vec<InvalidVector>,
}

#[derive(Deserialize)]
struct InvalidVector {
    id: String,
    expected_stage: Stage,
    expected_code: String,
    input: String,
    note: String,
}

#[test]
fn locked_negative_refusal_vectors_all_match_exact_stage_and_code() {
    let path = repo_root().join("fixtures/invalid/cases.json");
    let raw = fs::read_to_string(&path).expect("read invalid cases.json");
    let parsed: InvalidVectorFile = serde_json::from_str(&raw).expect("parse cases.json");

    assert!(
        parsed.vectors.len() >= 102,
        "expected >= 102 negative vectors, found {}",
        parsed.vectors.len()
    );

    let mut parse_n = 0;
    let mut schema_n = 0;
    let mut semantic_n = 0;

    for v in &parsed.vectors {
        let outcome = check_json(&v.input);
        assert!(
            !outcome.ok,
            "vector `{}` ({}) unexpectedly passed validation",
            v.id, v.note
        );
        assert_eq!(
            outcome.failed_stage,
            Some(v.expected_stage),
            "vector `{}` ({}) failed at wrong stage: got {:?}, expected {:?}; diags={:?}",
            v.id,
            v.note,
            outcome.failed_stage,
            v.expected_stage,
            outcome.diagnostics
        );
        assert!(
            !outcome.diagnostics.is_empty(),
            "vector `{}` produced no diagnostics",
            v.id
        );
        let first = &outcome.diagnostics[0];
        assert_eq!(
            first.code, v.expected_code,
            "vector `{}` ({}) wrong error code: got `{}`, expected `{}` (msg: {})",
            v.id, v.note, first.code, v.expected_code, first.message
        );
        assert!(!first.path.is_empty(), "vector `{}` empty path", v.id);
        assert!(!first.message.is_empty(), "vector `{}` empty message", v.id);
        assert!(
            !first.fix_hint.is_empty(),
            "vector `{}` empty fix_hint",
            v.id
        );

        match v.expected_stage {
            Stage::Parse => parse_n += 1,
            Stage::Schema => schema_n += 1,
            Stage::Semantic => semantic_n += 1,
        }
    }

    assert!(parse_n >= 16, "expected >= 16 parse vectors, got {parse_n}");
    assert!(schema_n >= 26, "expected >= 26 schema vectors, got {schema_n}");
    assert!(
        semantic_n >= 70,
        "expected >= 70 semantic vectors, got {semantic_n}"
    );
}

#[test]
fn oversize_input_rejected_at_parse_stage() {
    let huge = format!("{{\"schema\":\"wake-gate/v1\",\"pad\":\"{}\"}}", "a".repeat(263_000));
    let outcome = check_json(&huge);
    assert!(!outcome.ok);
    assert_eq!(outcome.failed_stage, Some(Stage::Parse));
    assert_eq!(outcome.diagnostics[0].code, parse_codes::INPUT_TOO_LARGE);
}

#[test]
fn stage_ordering_short_circuits_earlier_stages() {
    // Malformed JSON that also lacks schema and has an invalid read path must stop at Parse.
    let parse_and_semantic = r#"{"schema":"wake-gate/v1", "when":{"read":"eval(1)"},}"#;
    let out1 = check_json(parse_and_semantic);
    assert_eq!(out1.failed_stage, Some(Stage::Parse));
    assert_eq!(out1.diagnostics[0].code, parse_codes::INVALID_JSON_SYNTAX);

    // Valid JSON missing required fields AND containing an injection read path must stop at Schema.
    let schema_and_semantic = r#"{"schema":"wake-gate/v1","id":"r1","when":{"read":"eval(1)","op":"eq","value":1}}"#;
    let out2 = check_json(schema_and_semantic);
    assert_eq!(out2.failed_stage, Some(Stage::Schema));
}

#[test]
fn valid_fixtures_compile_roundtrip_wire_sig_text_and_human() {
    let valid_dir = repo_root().join("fixtures/valid");
    let mut entries: Vec<PathBuf> = fs::read_dir(&valid_dir)
        .expect("read fixtures/valid")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();
    assert!(entries.len() >= 10, "expected >= 10 valid fixtures");

    for path in entries {
        let raw = fs::read_to_string(&path).expect("read valid fixture");
        let doc = compile_json(&raw)
            .unwrap_or_else(|e| panic!("fixture `{}` failed check: {:?}", path.display(), e));
        let norm = normalize_document(&doc);
        let digest1 = content_digest(&doc);

        // 1. Binary wire round-trip
        let wire = encode_wire(&doc);
        let decoded = decode_wire(&wire)
            .unwrap_or_else(|e| panic!("wire decode failed for `{}`: {e}", path.display()));
        assert_eq!(decoded, norm, "binary wire round-trip mismatch on `{}`", path.display());
        assert_eq!(content_digest(&decoded), digest1);
        assert_eq!(encode_wire(&decoded), wire, "re-encoded wire not byte-identical");

        // 2. Canonical JSON round-trip
        let canon_str = serde_json::to_string(&to_canonical_json(&doc)).unwrap();
        let reparsed = compile_json(&canon_str).expect("canonical JSON must recompile cleanly");
        assert_eq!(content_digest(&reparsed), digest1);
        assert_eq!(encode_wire(&reparsed), wire);

        // 3. SIG v7 compact text round-trip
        let sig_pkt = encode_sig_text(&doc);
        let from_sig = decode_sig_text(&sig_pkt)
            .unwrap_or_else(|e| panic!("SIG text decode failed for `{}`: {e}", path.display()));
        assert_eq!(from_sig, norm, "SIG v7 text round-trip mismatch on `{}`", path.display());
        assert_eq!(content_digest(&from_sig), digest1);

        // 4. Lossless deterministic human projection directly from binary wire bytes
        let human_from_wire = render_human_from_wire(&wire).expect("render_human_from_wire");
        let human_from_doc = render_human(&doc);
        assert_eq!(human_from_wire, human_from_doc);
        assert!(human_from_wire.contains(&digest1[..12]));

        match &norm {
            Document::WakeGate(w) => {
                assert!(human_from_wire.contains(&w.id));
                assert!(human_from_wire.contains(&w.when.primary.read.to_string()));
                assert!(human_from_wire.contains(w.emit.action.as_str()));
                for ext in &w.extract {
                    assert!(human_from_wire.contains(&ext.alias));
                    assert!(human_from_wire.contains(&ext.read.to_string()));
                }
            }
            Document::Handoff(h) => {
                assert!(human_from_wire.contains(&h.id));
                assert!(human_from_wire.contains(&h.task.title));
                assert!(human_from_wire.contains(&h.task.next_action));
                for f in &h.facts {
                    assert!(human_from_wire.contains(&f.key));
                }
                for d in &h.decisions {
                    assert!(human_from_wire.contains(&d.summary));
                }
                for b in &h.blockers {
                    assert!(human_from_wire.contains(&b.summary));
                }
                for f in &h.files {
                    assert!(human_from_wire.contains(&f.path));
                }
                for c in &h.checks {
                    assert!(human_from_wire.contains(&c.name));
                }
            }
            Document::PeerHandoff(p) => {
                assert!(human_from_wire.contains(&p.id));
                assert!(human_from_wire.contains(&p.from_session));
                assert!(human_from_wire.contains(&p.to_session));
                for f in &p.active_facts {
                    assert!(human_from_wire.contains(&f.key));
                    assert!(human_from_wire.contains(&f.source));
                }
                for c in &p.superseded_claims {
                    assert!(human_from_wire.contains(&c.key));
                    assert!(human_from_wire.contains(&c.reason));
                }
                for d in &p.decisions {
                    assert!(human_from_wire.contains(&d.summary));
                    assert!(human_from_wire.contains(&d.rationale));
                }
                for b in &p.open_blockers {
                    assert!(human_from_wire.contains(&b.summary));
                }
                for f in &p.verified_files {
                    assert!(human_from_wire.contains(&f.path));
                }
                for a in &p.next_actions {
                    assert!(human_from_wire.contains(a));
                }
            }
            Document::ToolPolicy(t) => {
                assert!(human_from_wire.contains(&t.id));
                assert!(human_from_wire.contains(&t.subject));
                assert!(human_from_wire.contains(t.on_violation.as_str()));
                for h in &t.allow_hosts {
                    assert!(human_from_wire.contains(h));
                }
                for p in &t.allow_paths {
                    assert!(human_from_wire.contains(p));
                }
                for c in &t.allow_commands {
                    assert!(human_from_wire.contains(c));
                }
                for pred in &t.audit_filters {
                    assert!(human_from_wire.contains(&pred.read.to_string()));
                }
            }
        }
    }
}

#[test]
fn canonical_invariance_keys_comments_defaults_sets_and_numeric_types() {
    let wg_a = r#"{
      "schema": "wake-gate/v1",
      "id": "rule-inv",
      "version": 1,
      "description": "Original wording",
      "comment": "Author note A",
      "event_source": "sensor",
      "when": {
        "read": "payload.kind",
        "op": "in",
        "value": ["thermal", "motion"],
        "and": [
          {"read": "state.armed", "op": "eq", "value": true},
          {"read": "payload.score", "op": "gte", "value": 0.8}
        ]
      },
      "quiet_window_s": 120,
      "extract": [
        {"as": "z_zone", "read": "payload.zone"},
        {"as": "a_score", "read": "payload.score"}
      ],
      "emit": {
        "action": "wake_agent",
        "severity": "high",
        "tags": ["zeta", "alpha", "zeta"]
      }
    }"#;

    // Reordered keys, different description/comment, reordered sets/collections, compact formatting
    let wg_b = r#"{"emit":{"tags":["alpha","zeta"],"severity":"high","action":"wake_agent"},"extract":[{"read":"payload.score","as":"a_score"},{"read":"payload.zone","as":"z_zone"}],"quiet_window_s":120,"when":{"and":[{"value":0.8,"op":"gte","read":"payload.score"},{"value":true,"op":"eq","read":"state.armed"}],"value":["motion","thermal"],"op":"in","read":"payload.kind"},"event_source":"sensor","version":1,"id":"rule-inv","schema":"wake-gate/v1","description":"Completely rewritten prose"}"#;

    let doc_a = compile_json(wg_a).expect("wg_a valid");
    let doc_b = compile_json(wg_b).expect("wg_b valid");
    assert_eq!(content_digest(&doc_a), content_digest(&doc_b));
    assert_eq!(encode_wire(&doc_a), encode_wire(&doc_b));
    assert_eq!(render_human(&doc_a), render_human(&doc_b));

    // Handoff: explicit default `status: "active"`, `resolved: false`, reordered arrays, comment edit
    let ho_a = r#"{
      "schema": "handoff/v1",
      "id": "ho-inv",
      "version": 1,
      "comment": "first draft",
      "task": {"id":"T1","title":"Demo","from_agent":"a","to_agent":"b","next_action":"ship"},
      "status": "blocked",
      "facts": [
        {"key": "b_fact", "value": 1, "status": "active"},
        {"key": "a_fact", "value": true}
      ],
      "decisions": [],
      "blockers": [{"id":"b1","summary":"wait","severity":"low","resolved":false}],
      "files": [],
      "checks": []
    }"#;
    let ho_b = r#"{
      "checks": [],
      "files": [],
      "blockers": [{"severity":"low","summary":"wait","id":"b1"}],
      "decisions": [],
      "facts": [
        {"value": true, "key": "a_fact", "status": "active"},
        {"value": 1, "key": "b_fact"}
      ],
      "status": "blocked",
      "task": {"next_action":"ship","to_agent":"b","from_agent":"a","title":"Demo","id":"T1"},
      "version": 1,
      "id": "ho-inv",
      "schema": "handoff/v1"
    }"#;
    let d_ho_a = compile_json(ho_a).expect("ho_a valid");
    let d_ho_b = compile_json(ho_b).expect("ho_b valid");
    assert_eq!(content_digest(&d_ho_a), content_digest(&d_ho_b));
    assert_eq!(encode_wire(&d_ho_a), encode_wire(&d_ho_b));

    // Numeric identity distinction: int `1` vs float `1.0`, and `0.0` vs `-0.0` MUST produce distinct digests.
    let ho_float = ho_b.replace(r#""value": 1"#, r#""value": 1.0"#);
    let d_ho_float = compile_json(&ho_float).expect("ho_float valid");
    assert_ne!(
        content_digest(&d_ho_b),
        content_digest(&d_ho_float),
        "int 1 and float 1.0 must have distinct canonical identities"
    );

    let ho_pos_zero = ho_b.replace(r#""value": 1"#, r#""value": 0.0"#);
    let ho_neg_zero = ho_b.replace(r#""value": 1"#, r#""value": -0.0"#);
    assert_ne!(
        content_digest(&compile_json(&ho_pos_zero).unwrap()),
        content_digest(&compile_json(&ho_neg_zero).unwrap()),
        "0.0 and -0.0 must have distinct canonical identities"
    );
}

#[test]
fn bounded_read_grammar_and_evaluator_work_safely() {
    let ctx = json!({
        "event": { "region": "eu-west-2", "ts": 1700000000 },
        "payload": {
            "zone": "hallway",
            "confidence": 0.91,
            "tags": ["motion", "person"],
            "readings": [{"v": 3.2}, {"v": 3.4}],
            "note": null
        },
        "state": { "armed": true },
        "meta": { "device_id": "pir-01" }
    });

    assert_eq!(
        eval_read(&parse_read("payload.zone", "/r").unwrap(), &ctx),
        Some(json!("hallway"))
    );
    assert_eq!(
        eval_read(&parse_read("payload.readings[1].v", "/r").unwrap(), &ctx),
        Some(json!(3.4))
    );
    assert_eq!(
        eval_read(&parse_read("payload.tags.len()", "/r").unwrap(), &ctx),
        Some(json!(2))
    );
    assert_eq!(
        eval_read(&parse_read("payload.zone.len()", "/r").unwrap(), &ctx),
        Some(json!(7))
    );
    assert_eq!(
        eval_read(&parse_read("payload.zone.exists()", "/r").unwrap(), &ctx),
        Some(json!(true))
    );
    assert_eq!(
        eval_read(&parse_read("payload.note.exists()", "/r").unwrap(), &ctx),
        Some(json!(false))
    );
    assert_eq!(
        eval_read(&parse_read("payload.missing.exists()", "/r").unwrap(), &ctx),
        Some(json!(false))
    );
    // Out-of-bounds runtime array index returns None without panic.
    assert_eq!(
        eval_read(&parse_read("payload.readings[99]", "/r").unwrap(), &ctx),
        None
    );

    // Exact depth 4 allowed; depth 5 rejected.
    assert!(parse_read("payload.a.b.c.d", "/r").is_ok());
    let err5 = parse_read("payload.a.b.c.d.e", "/r").unwrap_err();
    assert_eq!(err5.code, semantic_codes::READ_DEPTH_EXCEEDED);

    // Evaluate wake-gate rule directly against matching & non-matching events.
    let rule_raw = fs::read_to_string(repo_root().join("fixtures/valid/wake-gate-motion-alert.json")).unwrap();
    let Document::WakeGate(rule) = compile_json(&rule_raw).unwrap() else {
        panic!("expected wake-gate");
    };
    assert!(rule.when.eval(&ctx));

    let mut disarmed = ctx.clone();
    disarmed["state"]["armed"] = json!(false);
    assert!(!rule.when.eval(&disarmed));
}

#[test]
fn wire_crc32_encoding_id_and_single_bit_flip_fail_closed() {
    // Standard IEEE 802.3 CRC-32 check value
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    // 64-bit encoding_id equals first 8 bytes of SHA-256(schema_id)
    let mut h = Sha256::new();
    h.update(b"wake-gate/v1");
    let d = h.finalize();
    let expected_enc = u64::from_be_bytes(d[..8].try_into().unwrap());
    assert_eq!(encoding_id("wake-gate/v1"), expected_enc);

    let raw = fs::read_to_string(repo_root().join("fixtures/valid/handoff-build-triage.json")).unwrap();
    let doc = compile_json(&raw).unwrap();
    let wire = encode_wire(&doc);

    // Flipping any single bit at ANY position in the frame must fail closed!
    for i in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[i] ^= 0x01;
        let res = decode_wire(&tampered);
        assert!(res.is_err(), "bit flip at byte {i} was NOT rejected");
    }

    // Truncated frame fails closed.
    assert!(matches!(
        decode_wire(&wire[..10]),
        Err(WireError::TooShort(_))
    ));
    // Trailing extra byte fails closed.
    let mut extended = wire.clone();
    extended.push(0x00);
    assert!(decode_wire(&extended).is_err());
}

#[test]
fn receipt_signing_tamper_detection_and_external_key_boundary() {
    let root = repo_root();
    let src_path = root.join("fixtures/valid/wake-gate-motion-alert.json");
    let src = fs::read_to_string(&src_path).unwrap();

    // Create a temporary directory strictly OUTSIDE the project root (in std::env::temp_dir()).
    let tmp_dir = std::env::temp_dir().join(format!(
        "sig-dsl-kit-receipt-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let ext_key_path = tmp_dir.join("external.key");
    let secret = "test-external-hmac-key-do-not-commit-0123456789";
    fs::write(&ext_key_path, secret).unwrap();

    // 1. Insecure permissions (0644) must fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_external_key_from_path(&ext_key_path, &root).unwrap_err();
        assert!(
            matches!(err, ReceiptError::InsecureKeyPermissions(_, _)),
            "expected InsecureKeyPermissions, got {err}"
        );
        fs::set_permissions(&ext_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 2. Key path located inside the project directory MUST fail closed.
    let inside_path = root.join("Cargo.toml");
    let inside_err = load_external_key_from_path(&inside_path, &root).unwrap_err();
    assert!(
        matches!(inside_err, ReceiptError::KeyInsideProjectDir(_, _)),
        "expected KeyInsideProjectDir, got {inside_err}"
    );

    // 3. Symlink outside project pointing INSIDE project directory MUST also fail closed.
    #[cfg(unix)]
    {
        let sneaky_link = tmp_dir.join("symlink-into-repo.key");
        std::os::unix::fs::symlink(&inside_path, &sneaky_link).unwrap();
        let link_err = load_external_key_from_path(&sneaky_link, &root).unwrap_err();
        assert!(
            matches!(link_err, ReceiptError::KeyInsideProjectDir(_, _)),
            "symlink pointing into project dir must fail closed, got {link_err}"
        );
    }

    // 4. Valid external key signs and verifies cleanly.
    let key = load_external_key_from_path(&ext_key_path, &root).expect("load external 0600 key");
    let (receipt, wire) = sign_receipt(&src, &key).expect("sign receipt");
    verify_receipt(&receipt, &src, Some(&wire), &key).expect("verify authentic receipt");

    // 5. Editing non-semantic comment/description keeps canonical identity & receipt valid.
    let mut v: Value = serde_json::from_str(&src).unwrap();
    v["comment"] = json!("Harmless authoring note added later");
    let src_with_comment = serde_json::to_string_pretty(&v).unwrap();
    verify_receipt(&receipt, &src_with_comment, Some(&wire), &key)
        .expect("non-semantic comment change should preserve canonical digest");

    // 6. 1-byte semantic tamper in source JSON fails closed.
    let tampered_src = src.replace("300", "301");
    assert!(matches!(
        verify_receipt(&receipt, &tampered_src, Some(&wire), &key),
        Err(ReceiptError::ContentDigestMismatch { .. })
    ));

    // 7. 1-byte flip in wire bytes fails closed.
    let mut tampered_wire = wire.clone();
    let mid = tampered_wire.len() / 2;
    tampered_wire[mid] ^= 0x01;
    assert!(matches!(
        verify_receipt(&receipt, &src, Some(&tampered_wire), &key),
        Err(ReceiptError::WireDigestMismatch { .. })
    ));

    // 8. 1-byte flip in receipt `content_digest` fails closed (HMAC mismatch).
    let mut bad_digest = receipt.clone();
    let first_ch = if bad_digest.content_digest.starts_with('a') { 'b' } else { 'a' };
    bad_digest.content_digest.replace_range(0..1, &first_ch.to_string());
    assert!(matches!(
        verify_receipt(&bad_digest, &src, Some(&wire), &key),
        Err(ReceiptError::HmacMismatch)
    ));

    // 9. 1-byte flip in receipt `hmac_sha256` fails closed.
    let mut bad_hmac = receipt.clone();
    let h_ch = if bad_hmac.hmac_sha256.starts_with('0') { '1' } else { '0' };
    bad_hmac.hmac_sha256.replace_range(0..1, &h_ch.to_string());
    assert!(matches!(
        verify_receipt(&bad_hmac, &src, Some(&wire), &key),
        Err(ReceiptError::HmacMismatch)
    ));

    // 10. Wrong key fails closed.
    let wrong_key = b"completely-different-external-key-9876543210";
    assert!(matches!(
        verify_receipt(&receipt, &src, Some(&wire), wrong_key),
        Err(ReceiptError::HmacMismatch)
    ));

    // 11. Tampering with `policy_digest`, `timestamp_utc`, `schema_id`, or `receipt_version` fails closed.
    let mut bad_policy = receipt.clone();
    bad_policy.policy_digest = "0".repeat(64);
    assert!(matches!(
        verify_receipt(&bad_policy, &src, Some(&wire), &key),
        Err(ReceiptError::HmacMismatch)
    ));

    let mut bad_ts = receipt.clone();
    bad_ts.timestamp_utc = "2099-01-01T00:00:00Z".into();
    assert!(matches!(
        verify_receipt(&bad_ts, &src, Some(&wire), &key),
        Err(ReceiptError::HmacMismatch)
    ));

    let mut bad_ver = receipt.clone();
    bad_ver.receipt_version = "sig-dsl-receipt/99".into();
    assert!(matches!(
        verify_receipt(&bad_ver, &src, Some(&wire), &key),
        Err(ReceiptError::UnsupportedReceiptVersion(_))
    ));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn wire_header_validation_and_string_dictionary_deduplication() {
    let raw = fs::read_to_string(repo_root().join("fixtures/valid/wake-gate-peer-delta.json")).unwrap();
    let doc = compile_json(&raw).unwrap();
    let wire = encode_wire(&doc);

    // Helper to re-sign CRC-32 so we explicitly exercise header checks beyond CRC!
    let resign_crc = |mut frame: Vec<u8>| -> Vec<u8> {
        let end = frame.len() - 4;
        let crc = crc32_ieee(&frame[..end]);
        frame[end..].copy_from_slice(&crc.to_be_bytes());
        frame
    };

    // Bad magic
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert!(matches!(decode_wire(&resign_crc(bad_magic)), Err(WireError::InvalidMagic)));

    // Unsupported version
    let mut bad_ver = wire.clone();
    bad_ver[4] = 9;
    assert!(matches!(decode_wire(&resign_crc(bad_ver)), Err(WireError::UnsupportedVersion(9))));

    // Non-zero flags
    let mut bad_flags = wire.clone();
    bad_flags[5] = 0x02;
    assert!(matches!(decode_wire(&resign_crc(bad_flags)), Err(WireError::UnsupportedFlags(0x02))));

    // Unknown 64-bit encoding_id
    let mut bad_enc = wire.clone();
    bad_enc[6..14].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_be_bytes());
    assert!(matches!(
        decode_wire(&resign_crc(bad_enc)),
        Err(WireError::UnknownEncodingId(0xDEAD_BEEF_CAFE_BABE))
    ));

    // String dictionary deduplication: document with repeated long identifiers encodes compactly and round-trips cleanly.
    let repeated_agent = "sentinel-long-repeated-worker-agent-identifier";
    let ho_rep = json!({
        "schema": "handoff/v1",
        "id": "dict-dedup-test",
        "version": 1,
        "task": {
            "id": "DICT-1",
            "title": "Verify frame dictionary deduplication",
            "from_agent": repeated_agent,
            "to_agent": repeated_agent,
            "next_action": "Confirm lossless decode"
        },
        "status": "in_progress",
        "facts": [{"key": "owner_ref", "value": repeated_agent}],
        "decisions": [],
        "blockers": [
            {"id": "b1", "summary": "Pending", "severity": "low", "owner": repeated_agent},
            {"id": "b2", "summary": "Pending", "severity": "low", "owner": repeated_agent}
        ],
        "files": [],
        "checks": []
    });
    let doc_rep = compile_json(&ho_rep.to_string()).unwrap();
    let wire_rep = encode_wire(&doc_rep);
    // Repeated string (46 bytes) appears 5 times (230 bytes naive) + "Pending" twice, yet entire wire is far smaller.
    assert!(
        wire_rep.len() < 240,
        "expected string dictionary deduplication to compress repeated identifiers, got {} bytes",
        wire_rep.len()
    );
    assert_eq!(decode_wire(&wire_rep).unwrap(), normalize_document(&doc_rep));
}

#[test]
fn all_predicate_operators_evaluate_deterministically() {
    let ctx = json!({
        "event": { "cluster": "prod-eu-west" },
        "payload": {
            "status": "degraded",
            "temp": 80.5,
            "count": 3,
            "note": "high latency spike",
            "opt": "present"
        },
        "state": { "armed": true },
        "meta": { "id": "m1" }
    });

    let cases: &[(&str, &str, Option<Value>, bool)] = &[
        ("payload.status", "eq", Some(json!("degraded")), true),
        ("payload.status", "ne", Some(json!("healthy")), true),
        ("payload.temp", "gt", Some(json!(80.0)), true),
        ("payload.temp", "gte", Some(json!(80.5)), true),
        ("payload.count", "lt", Some(json!(4)), true),
        ("payload.count", "lte", Some(json!(3)), true),
        ("payload.opt", "exists", None, true),
        ("payload.missing", "exists", None, false),
        ("payload.status", "in", Some(json!(["degraded", "down"])), true),
        ("payload.note", "contains", Some(json!("latency")), true),
        ("event.cluster", "contains", Some(json!("us-east")), false),
    ];

    for (read, op, val, expected) in cases {
        let mut when = json!({ "read": read, "op": op });
        if let Some(v) = val {
            when["value"] = v.clone();
        }
        let rule_json = json!({
            "schema": "wake-gate/v1",
            "id": "op-test",
            "version": 1,
            "event_source": "sensor",
            "when": when,
            "quiet_window_s": 0,
            "extract": [{ "as": "v", "read": "meta.id" }],
            "emit": { "action": "log_only", "severity": "info" }
        });
        let Document::WakeGate(rule) = compile_json(&rule_json.to_string()).unwrap() else {
            panic!("expected wake-gate");
        };
        assert_eq!(
            rule.when.eval(&ctx),
            *expected,
            "operator `{op}` on `{read}` gave unexpected result"
        );
    }
}

#[test]
fn peer_handoff_and_tool_policy_canonical_invariance_crc_and_receipts() {
    // 1. peer-handoff/v1 canonical invariance (key order, comment stripping, collection sorting)
    let ph_a = r#"{
      "schema": "peer-handoff/v1",
      "id": "ph-inv-demo",
      "comment": "draft comment A",
      "from_session": "s1@host#1",
      "to_session": "s2@host#2",
      "status": "handoff",
      "active_facts": [
        {"key": "z_num", "value": 1, "source": "unit"},
        {"key": "a_flag", "value": true, "source": "cli"}
      ],
      "superseded_claims": [
        {"key": "old_b", "value": 2, "disposition": "superseded", "reason": "bumped", "replaced_by": "z_num"},
        {"key": "old_a", "value": false, "disposition": "refuted", "reason": "disproved"}
      ],
      "decisions": [
        {"id": "d2", "summary": "Skip cache", "status": "rejected", "rationale": "Stale risk"},
        {"id": "d1", "summary": "Use CRC-32", "status": "accepted", "rationale": "Fail closed"}
      ],
      "open_blockers": [
        {"id": "b2", "summary": "Cert pending", "resolved": false, "owner": "s2@host#2"},
        {"id": "b1", "summary": "Old bug", "resolved": true}
      ],
      "verified_files": [
        {"path": "src/z.rs", "check_status": "pass"},
        {"path": "src/a.rs", "sha256_prefix": "0123456789abcdef"}
      ],
      "next_actions": ["Step one", "Step two"]
    }"#;

    let ph_b = r#"{"next_actions":["Step one","Step two"],"verified_files":[{"sha256_prefix":"0123456789abcdef","path":"src/a.rs"},{"check_status":"pass","path":"src/z.rs"}],"open_blockers":[{"resolved":true,"summary":"Old bug","id":"b1"},{"owner":"s2@host#2","resolved":false,"summary":"Cert pending","id":"b2"}],"decisions":[{"rationale":"Fail closed","status":"accepted","summary":"Use CRC-32","id":"d1"},{"rationale":"Stale risk","status":"rejected","summary":"Skip cache","id":"d2"}],"superseded_claims":[{"reason":"disproved","disposition":"refuted","value":false,"key":"old_a"},{"replaced_by":"z_num","reason":"bumped","disposition":"superseded","value":2,"key":"old_b"}],"active_facts":[{"source":"cli","value":true,"key":"a_flag"},{"source":"unit","value":1,"key":"z_num"}],"status":"handoff","to_session":"s2@host#2","from_session":"s1@host#1","id":"ph-inv-demo","schema":"peer-handoff/v1"}"#;

    let d_ph_a = compile_json(ph_a).expect("ph_a valid");
    let d_ph_b = compile_json(ph_b).expect("ph_b valid");
    assert_eq!(content_digest(&d_ph_a), content_digest(&d_ph_b));
    assert_eq!(encode_wire(&d_ph_a), encode_wire(&d_ph_b));
    assert_eq!(render_human(&d_ph_a), render_human(&d_ph_b));

    // Typed numeric distinction on peer-handoff/v1: 1 vs 1.0, and 0.0 vs -0.0
    let ph_float = ph_b.replace(r#""value":1"#, r#""value":1.0"#);
    assert_ne!(
        content_digest(&d_ph_b),
        content_digest(&compile_json(&ph_float).unwrap())
    );
    let ph_pz = ph_b.replace(r#""value":1"#, r#""value":0.0"#);
    let ph_nz = ph_b.replace(r#""value":1"#, r#""value":-0.0"#);
    assert_ne!(
        content_digest(&compile_json(&ph_pz).unwrap()),
        content_digest(&compile_json(&ph_nz).unwrap())
    );

    // 2. tool-policy/v1 canonical invariance (set deduplication, key order, comment/description stripping)
    let tp_a = r#"{
      "schema": "tool-policy/v1",
      "id": "tp-inv-demo",
      "description": "Original policy description",
      "comment": "Note 1",
      "subject": "agent:tester",
      "allow_hosts": ["spark3.tail1af4ee.ts.net:8888", "spark1.tail1af4ee.ts.net:8888", "spark3.tail1af4ee.ts.net:8888"],
      "allow_paths": ["schemas", "crates/sig-dsl-core", "schemas"],
      "allow_commands": ["git status", "cargo test", "git status"],
      "max_steps": 60,
      "max_tokens": 120000,
      "rate_per_min": 20,
      "audit_filters": [
        {"read": "payload.tool", "op": "in", "value": ["write_file", "run_command", "write_file"]},
        {"read": "meta.elevated", "op": "eq", "value": true}
      ],
      "on_violation": "halt"
    }"#;
    let tp_b = r#"{"on_violation":"halt","audit_filters":[{"value":true,"op":"eq","read":"meta.elevated"},{"value":["run_command","write_file"],"op":"in","read":"payload.tool"}],"rate_per_min":20,"max_tokens":120000,"max_steps":60,"allow_commands":["cargo test","git status"],"allow_paths":["crates/sig-dsl-core","schemas"],"allow_hosts":["spark1.tail1af4ee.ts.net:8888","spark3.tail1af4ee.ts.net:8888"],"subject":"agent:tester","id":"tp-inv-demo","schema":"tool-policy/v1","description":"Rewritten description"}"#;

    let d_tp_a = compile_json(tp_a).expect("tp_a valid");
    let d_tp_b = compile_json(tp_b).expect("tp_b valid");
    assert_eq!(content_digest(&d_tp_a), content_digest(&d_tp_b));
    assert_eq!(encode_wire(&d_tp_a), encode_wire(&d_tp_b));
    assert_eq!(render_human(&d_tp_a), render_human(&d_tp_b));

    // ToolPolicy audit_filters evaluation via read.rs
    let Document::ToolPolicy(ref tp_doc) = d_tp_b else {
        panic!("expected tool policy");
    };
    assert!(tp_doc.matches_audit(&json!({"payload": {"tool": "run_command"}, "meta": {"elevated": false}})));
    assert!(tp_doc.matches_audit(&json!({"payload": {"tool": "read_file"}, "meta": {"elevated": true}})));
    assert!(!tp_doc.matches_audit(&json!({"payload": {"tool": "read_file"}, "meta": {"elevated": false}})));

    // 3. Single-bit CRC-32 flip fail-closed AND receipt sign + verify_receipt + verify_receipt_wire on BOTH new schemas
    let key = b"test-key-material-00000000000000";
    for src in [ph_a, tp_a] {
        let (receipt, wire) = sign_receipt(src, key).expect("sign receipt");
        verify_receipt(&receipt, src, Some(&wire), key).expect("verify receipt with src+wire");
        verify_receipt_wire(&receipt, &wire, key).expect("verify receipt directly from wire");

        // Every single byte flip in SDSL wire fails CRC-32 AND fails verify_receipt_wire
        for i in 0..wire.len() {
            let mut flipped = wire.clone();
            flipped[i] ^= 0x01;
            assert!(decode_wire(&flipped).is_err(), "bit flip at {i} passed decode_wire");
            assert!(
                verify_receipt_wire(&receipt, &flipped, key).is_err(),
                "bit flip at {i} passed verify_receipt_wire"
            );
        }

        // Tampered HMAC fails closed
        let mut bad_rec = receipt.clone();
        let repl = if bad_rec.hmac_sha256.starts_with('0') { "1" } else { "0" };
        bad_rec.hmac_sha256.replace_range(0..1, repl);
        assert!(matches!(
            verify_receipt_wire(&bad_rec, &wire, key),
            Err(ReceiptError::HmacMismatch)
        ));
    }
}

