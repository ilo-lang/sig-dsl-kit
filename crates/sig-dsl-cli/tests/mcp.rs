use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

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

struct McpHarness {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpHarness {
    fn spawn(cwd: &Path) -> Self {
        let mut child = Command::new(bin_path())
            .current_dir(cwd)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn `sig-dsl mcp`");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send_notification(&mut self, method: &str, params: Value) {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        self.stdin.flush().unwrap();

        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp response");
        assert!(n > 0, "unexpected EOF from `sig-dsl mcp`");
        let resp: Value = serde_json::from_str(&line).expect("valid JSON-RPC response");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.call(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error for tool `{name}`: {resp}"
        );
        let result = &resp["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .expect("content[0].text string");
        let parsed: Value = serde_json::from_str(text).expect("tool JSON text");
        assert_eq!(parsed, result["structuredContent"]);
        result.clone()
    }

    fn send_raw_line(&mut self, raw: &str) -> Value {
        writeln!(self.stdin, "{raw}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read raw response");
        assert!(n > 0);
        serde_json::from_str(&line).expect("valid JSON-RPC error response")
    }
}

impl Drop for McpHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_initialize_tools_list_roundtrip_tamper_and_key_boundary() {
    let root = repo_root();
    let tmp = std::env::temp_dir().join(format!("sig-dsl-mcp-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Low-entropy test key strictly outside project root with 0600 permissions.
    let ext_key = tmp.join("mcp-ext.key");
    fs::write(&ext_key, "test-key-material-00000000000000").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_key, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut mcp = McpHarness::spawn(&root);

    // 1. initialize + notifications/initialized + ping
    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "mcp-test", "version": "0.1.0" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "sig-dsl-mcp");
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    mcp.send_notification("notifications/initialized", json!({}));
    let ping = mcp.call("ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    // 2. tools/list returns all 4 deterministic tools
    let listed = mcp.call("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "dsl_check",
            "dsl_encode_and_sign",
            "dsl_render_human",
            "dsl_verify_receipt"
        ]
    );

    // 3. dsl_check valid & invalid (Parse, Schema, Semantic)
    let ph_raw = fs::read_to_string(root.join("fixtures/valid/peer-handoff-mesh-sync.json")).unwrap();
    let tp_raw = fs::read_to_string(root.join("fixtures/valid/tool-policy-sandbox-ci.json")).unwrap();

    let chk_ph = mcp.call_tool("dsl_check", json!({ "json": ph_raw }));
    assert_eq!(chk_ph["isError"], false);
    assert_eq!(chk_ph["structuredContent"]["ok"], true);
    assert_eq!(chk_ph["structuredContent"]["schema_id"], "peer-handoff/v1");
    let ph_digest = chk_ph["structuredContent"]["content_digest"]
        .as_str()
        .unwrap()
        .to_string();

    let chk_tp = mcp.call_tool("dsl_check", json!({ "json": tp_raw }));
    assert_eq!(chk_tp["isError"], false);
    assert_eq!(chk_tp["structuredContent"]["schema_id"], "tool-policy/v1");

    // Invalid semantic input (wildcard host trap)
    let bad_tp = tp_raw.replace("127.0.0.1:8888", "*");
    let chk_bad = mcp.call_tool("dsl_check", json!({ "json": bad_tp }));
    assert_eq!(chk_bad["isError"], true);
    assert_eq!(chk_bad["structuredContent"]["ok"], false);
    assert_eq!(chk_bad["structuredContent"]["stage"], "semantic");
    assert_eq!(chk_bad["structuredContent"]["code"], "DSL-M021");
    assert!(!chk_bad["structuredContent"]["fix_hint"].as_str().unwrap().is_empty());

    // Invalid parse input (escaped duplicate key)
    let chk_parse = mcp.call_tool(
        "dsl_check",
        json!({ "json": r#"{"schema":"peer-handoff/v1","id":"a","i\u0064":"b"}"# }),
    );
    assert_eq!(chk_parse["isError"], true);
    assert_eq!(chk_parse["structuredContent"]["stage"], "parse");
    assert_eq!(chk_parse["structuredContent"]["code"], "DSL-P004");

    // Invalid schema input (missing required field)
    let chk_schema = mcp.call_tool(
        "dsl_check",
        json!({ "json": r#"{"schema":"tool-policy/v1","id":"only-id"}"# }),
    );
    assert_eq!(chk_schema["isError"], true);
    assert_eq!(chk_schema["structuredContent"]["stage"], "schema");
    assert_eq!(chk_schema["structuredContent"]["code"], "DSL-S003");

    // Also verify tool-policy/v1 full encode_and_sign -> render_human -> verify_receipt round-trip
    let enc_tp = mcp.call_tool(
        "dsl_encode_and_sign",
        json!({
            "json": tp_raw,
            "key_path": ext_key.to_str().unwrap()
        }),
    );
    assert_eq!(enc_tp["isError"], false);
    assert_eq!(enc_tp["structuredContent"]["schema_id"], "tool-policy/v1");
    assert_eq!(enc_tp["structuredContent"]["sig_v7_text"][1], "tp");
    let tp_wire_b64 = enc_tp["structuredContent"]["wire_b64"].as_str().unwrap().to_string();
    let tp_rec = enc_tp["structuredContent"]["receipt"].clone();
    let ver_tp = mcp.call_tool(
        "dsl_verify_receipt",
        json!({
            "receipt": tp_rec,
            "wire_b64": tp_wire_b64,
            "key_path": ext_key.to_str().unwrap()
        }),
    );
    assert_eq!(ver_tp["isError"], false);
    assert_eq!(ver_tp["structuredContent"]["ok"], true);

    // 4. dsl_encode_and_sign -> dsl_render_human -> dsl_verify_receipt round-trip
    let enc = mcp.call_tool(
        "dsl_encode_and_sign",
        json!({
            "json": ph_raw,
            "key_path": ext_key.to_str().unwrap()
        }),
    );
    assert_eq!(enc["isError"], false);
    let sc = &enc["structuredContent"];
    assert_eq!(sc["ok"], true);
    assert_eq!(sc["schema_id"], "peer-handoff/v1");
    assert_eq!(sc["content_digest"], ph_digest);
    let wire_b64 = sc["wire_b64"].as_str().unwrap().to_string();
    let wire_bytes = sc["wire_bytes"].as_u64().unwrap();
    assert!(wire_bytes > 20);
    assert_eq!(sc["sig_v7_text"][0], 7);
    assert_eq!(sc["sig_v7_text"][1], "ph");
    let wire_human = sc["wire_human"].as_str().unwrap().to_string();
    assert!(wire_human.contains("# Peer Handoff: `mesh-tls-cutover`"));
    assert!(wire_human.contains("SUPERSEDED"));
    let receipt = sc["receipt"].clone();

    // Render human directly from wire_b64
    let ren = mcp.call_tool("dsl_render_human", json!({ "wire_b64": wire_b64 }));
    assert_eq!(ren["isError"], false);
    assert_eq!(ren["structuredContent"]["ok"], true);
    assert_eq!(ren["structuredContent"]["wire_human"], wire_human);
    assert_eq!(ren["structuredContent"]["content_digest"], ph_digest);

    // Verify receipt against wire_b64 only, json only, and both
    for args in [
        json!({
            "receipt": receipt,
            "wire_b64": wire_b64,
            "key_path": ext_key.to_str().unwrap()
        }),
        json!({
            "receipt": receipt,
            "json": ph_raw,
            "key_path": ext_key.to_str().unwrap()
        }),
        json!({
            "receipt": receipt,
            "wire_b64": wire_b64,
            "json": ph_raw,
            "key_path": ext_key.to_str().unwrap()
        }),
    ] {
        let ver = mcp.call_tool("dsl_verify_receipt", args);
        assert_eq!(ver["isError"], false);
        assert_eq!(ver["structuredContent"]["ok"], true);
        assert_eq!(ver["structuredContent"]["content_digest"], ph_digest);
    }

    // 5. Tampered wire_b64 fails closed on CRC-32 in BOTH dsl_render_human and dsl_verify_receipt
    let mut bad_b64_chars: Vec<char> = wire_b64.chars().collect();
    let flip_idx = bad_b64_chars.len() / 2;
    bad_b64_chars[flip_idx] = if bad_b64_chars[flip_idx] == 'A' { 'B' } else { 'A' };
    let tampered_wire_b64: String = bad_b64_chars.into_iter().collect();

    let ren_bad = mcp.call_tool("dsl_render_human", json!({ "wire_b64": tampered_wire_b64 }));
    assert_eq!(ren_bad["isError"], true);
    assert_eq!(ren_bad["structuredContent"]["ok"], false);
    assert!(
        ren_bad["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("CRC-32")
            || ren_bad["structuredContent"]["error"]
                .as_str()
                .unwrap()
                .contains("base64")
    );

    let ver_bad_wire = mcp.call_tool(
        "dsl_verify_receipt",
        json!({
            "receipt": receipt,
            "wire_b64": tampered_wire_b64,
            "key_path": ext_key.to_str().unwrap()
        }),
    );
    assert_eq!(ver_bad_wire["isError"], true);
    assert_eq!(ver_bad_wire["structuredContent"]["ok"], false);

    // 6. Tampered receipt HMAC fails closed
    let mut bad_receipt = receipt.clone();
    let old_hmac = bad_receipt["hmac_sha256"].as_str().unwrap().to_string();
    let flipped_hmac = if let Some(rest) = old_hmac.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &old_hmac[1..])
    };
    bad_receipt["hmac_sha256"] = json!(flipped_hmac);

    let ver_bad_rec = mcp.call_tool(
        "dsl_verify_receipt",
        json!({
            "receipt": bad_receipt,
            "wire_b64": wire_b64,
            "key_path": ext_key.to_str().unwrap()
        }),
    );
    assert_eq!(ver_bad_rec["isError"], true);
    assert_eq!(ver_bad_rec["structuredContent"]["ok"], false);
    assert!(ver_bad_rec["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("HMAC"));

    // 7. In-project key AND symlink pointing into project MUST fail closed
    let in_repo_key = root.join("Cargo.toml");
    let enc_bad_key = mcp.call_tool(
        "dsl_encode_and_sign",
        json!({
            "json": ph_raw,
            "key_path": in_repo_key.to_str().unwrap()
        }),
    );
    assert_eq!(enc_bad_key["isError"], true);
    assert_eq!(enc_bad_key["structuredContent"]["ok"], false);
    assert!(enc_bad_key["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("inside"));

    #[cfg(unix)]
    {
        let sneaky_link = tmp.join("sneaky-in-repo.key");
        std::os::unix::fs::symlink(&in_repo_key, &sneaky_link).unwrap();
        let ver_bad_link = mcp.call_tool(
            "dsl_verify_receipt",
            json!({
                "receipt": receipt,
                "wire_b64": wire_b64,
                "key_path": sneaky_link.to_str().unwrap()
            }),
        );
        assert_eq!(ver_bad_link["isError"], true);
        assert_eq!(ver_bad_link["structuredContent"]["ok"], false);
        assert!(ver_bad_link["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("inside"));
    }

    // 8. Protocol error handling (malformed JSON line + unknown method keep server alive)
    let parse_err = mcp.send_raw_line("{not-json");
    assert_eq!(parse_err["error"]["code"], -32700);
    let method_err = mcp.call("unknown/method", json!({}));
    assert_eq!(method_err["error"]["code"], -32601);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mcp_env_receipt_key_resolution_and_in_project_refusal() {
    let root = repo_root();
    let tmp = std::env::temp_dir().join(format!("sig-dsl-mcp-env-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let ext_key = tmp.join("env-ext.key");
    fs::write(&ext_key, "test-key-material-00000000000000").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_key, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let ph_raw =
        fs::read_to_string(root.join("fixtures/valid/peer-handoff-release-done.json")).unwrap();

    // 1. Valid external key passed via $SIG_DSL_RECEIPT_KEY (no explicit key_path arg)
    let mut child = Command::new(bin_path())
        .current_dir(&root)
        .env("SIG_DSL_RECEIPT_KEY", ext_key.to_str().unwrap())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn `sig-dsl mcp` with env key");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "dsl_encode_and_sign",
            "arguments": { "json": ph_raw }
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["result"]["isError"], false);
    assert_eq!(resp["result"]["structuredContent"]["ok"], true);
    let _ = child.kill();
    let _ = child.wait();

    // 2. In-project key passed via $SIG_DSL_RECEIPT_KEY must fail closed
    let mut child2 = Command::new(bin_path())
        .current_dir(&root)
        .env("SIG_DSL_RECEIPT_KEY", root.join("Cargo.toml").to_str().unwrap())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn `sig-dsl mcp` with in-project env key");
    let mut stdin2 = child2.stdin.take().unwrap();
    let mut stdout2 = BufReader::new(child2.stdout.take().unwrap());

    writeln!(stdin2, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    stdin2.flush().unwrap();
    let mut line2 = String::new();
    stdout2.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["result"]["isError"], true);
    assert_eq!(resp2["result"]["structuredContent"]["ok"], false);
    assert!(resp2["result"]["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("inside"));
    let _ = child2.kill();
    let _ = child2.wait();

    let _ = fs::remove_dir_all(&tmp);
}
