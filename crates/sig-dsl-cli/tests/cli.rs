use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_sig-dsl")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn cli_check_normalize_encode_decode_render_eval_schema_stats_and_receipt() {
    let root = repo_root();
    let wg_fixture = root.join("fixtures/valid/wake-gate-motion-alert.json");
    let ho_fixture = root.join("fixtures/valid/handoff-build-triage.json");

    // 1. check
    let out = Command::new(bin_path())
        .args(["check", wg_fixture.to_str().unwrap()])
        .output()
        .expect("run check");
    assert!(out.status.success(), "check stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["schema_id"], "wake-gate/v1");

    // 2. normalize --digest-only
    let norm = Command::new(bin_path())
        .args(["normalize", "--digest-only", wg_fixture.to_str().unwrap()])
        .output()
        .expect("run normalize");
    assert!(norm.status.success());
    let digest = String::from_utf8(norm.stdout).unwrap().trim().to_string();
    assert_eq!(digest, v["content_digest"].as_str().unwrap());

    // 3. encode (binary + sig-text) -> decode -> render-human
    let tmp = std::env::temp_dir().join(format!("sig-dsl-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let wire_file = tmp.join("handoff.sdsl");
    let sig_file = tmp.join("handoff.sig.json");
    let enc_bin = Command::new(bin_path())
        .args([
            "encode",
            ho_fixture.to_str().unwrap(),
            "--format",
            "binary",
            "-o",
            wire_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(enc_bin.status.success());

    let enc_sig = Command::new(bin_path())
        .args([
            "encode",
            ho_fixture.to_str().unwrap(),
            "--format",
            "sig-text",
            "-o",
            sig_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(enc_sig.status.success());

    let dec_bin = Command::new(bin_path())
        .args(["decode", wire_file.to_str().unwrap(), "--format", "binary"])
        .output()
        .unwrap();
    assert!(dec_bin.status.success());
    let dec_sig = Command::new(bin_path())
        .args(["decode", sig_file.to_str().unwrap(), "--format", "sig-text"])
        .output()
        .unwrap();
    assert!(dec_sig.status.success());
    assert_eq!(dec_bin.stdout, dec_sig.stdout);

    let human = Command::new(bin_path())
        .args(["render-human", wire_file.to_str().unwrap(), "--from", "wire"])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_str = String::from_utf8(human.stdout).unwrap();
    assert!(human_str.contains("# Handoff: `codec-crc-triage`"));
    assert!(human_str.contains("SUPERSEDED"));

    // 4. eval-read (valid + injection refused)
    let data_file = tmp.join("ctx.json");
    fs::write(&data_file, r#"{"payload":{"items":[10,20,30]}}"#).unwrap();
    let eval_ok = Command::new(bin_path())
        .args(["eval-read", "payload.items[1]", "--data", data_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(eval_ok.status.success());
    let eval_v: Value = serde_json::from_slice(&eval_ok.stdout).unwrap();
    assert_eq!(eval_v["value"], 20);

    let eval_bad = Command::new(bin_path())
        .args(["eval-read", "eval(\"1+1\")", "--data", data_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!eval_bad.status.success());
    let eval_bad_v: Value = serde_json::from_slice(&eval_bad.stdout).unwrap();
    assert_eq!(eval_bad_v["ok"], false);
    assert_eq!(eval_bad_v["diagnostic"]["code"], "DSL-M002");

    // 5. schema wake-gate, handoff, peer-handoff, tool-policy
    for target in ["wake-gate", "handoff", "peer-handoff", "tool-policy"] {
        let sc = Command::new(bin_path()).args(["schema", target]).output().unwrap();
        assert!(sc.status.success());
        let sc_v: Value = serde_json::from_slice(&sc.stdout).unwrap();
        assert!(sc_v["$schema"].is_string());
    }

    // Check new schema fixtures via CLI
    for rel in [
        "fixtures/valid/peer-handoff-mesh-sync.json",
        "fixtures/valid/tool-policy-sandbox-ci.json",
    ] {
        let p = root.join(rel);
        let c = Command::new(bin_path()).args(["check", p.to_str().unwrap()]).output().unwrap();
        assert!(c.status.success(), "check {rel} failed: {}", String::from_utf8_lossy(&c.stdout));
    }

    // 6. stats
    let st = Command::new(bin_path())
        .args(["stats", ho_fixture.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert!(st_v["bytes"]["sdsl_binary_wire"].as_u64().unwrap() < st_v["bytes"]["raw_json"].as_u64().unwrap());

    // 7. receipt sign & verify with external 0600 key, and refuse key inside project dir
    let ext_key = tmp.join("ext.key");
    fs::write(&ext_key, "cli-test-secret-hmac-key-0123456789abcdef").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let rec_file = tmp.join("receipt.json");
    let rec_wire = tmp.join("receipt.sdsl");

    let sign = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "receipt",
            "sign",
            ho_fixture.to_str().unwrap(),
            "--wire",
            rec_wire.to_str().unwrap(),
            "-o",
            rec_file.to_str().unwrap(),
            "--key-file",
            ext_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sign.status.success(), "sign stderr: {}", String::from_utf8_lossy(&sign.stderr));

    let verify = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "receipt",
            "verify",
            rec_file.to_str().unwrap(),
            "--source",
            ho_fixture.to_str().unwrap(),
            "--wire",
            rec_wire.to_str().unwrap(),
            "--key-file",
            ext_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify.status.success(), "verify stdout: {}", String::from_utf8_lossy(&verify.stdout));

    // Refuse key located inside repo
    let bad_sign = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "receipt",
            "sign",
            ho_fixture.to_str().unwrap(),
            "--key-file",
            root.join("Cargo.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_sign.status.success());
    assert!(String::from_utf8_lossy(&bad_sign.stderr).contains("outside") || String::from_utf8_lossy(&bad_sign.stderr).contains("inside"));

    let _ = fs::remove_dir_all(&tmp);
}
