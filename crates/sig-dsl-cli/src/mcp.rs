use serde_json::{json, Value};
use sig_dsl_core::error::CheckOutcome;
use sig_dsl_core::human::render_human;
use sig_dsl_core::normalize::content_digest;
use sig_dsl_core::receipt::{
    resolve_external_key, sign_receipt, verify_receipt, verify_receipt_wire, Receipt,
};
use sig_dsl_core::wire::{decode_wire, encode_sig_text};
use sig_dsl_core::{check_json, compile_json};
use std::io::{self, BufRead, Write};
use std::path::Path;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

// ---------- Pure-stdlib strict RFC 4648 Base64 codec (zero extra crates) ----------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length (must be a multiple of 4)".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.chunks_exact(4);
    let total_chunks = chunks.len();

    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;

        if chunk[2] == b'=' && chunk[3] == b'=' {
            if !is_last {
                return Err("base64 padding `==` only permitted in final quartet".into());
            }
            if (b & 0x0F) != 0 {
                return Err("non-canonical base64 trailing bits before `==`".into());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("base64 padding `=` only permitted in final quartet".into());
            }
            let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            if (c & 0x03) != 0 {
                return Err("non-canonical base64 trailing bits before `=`".into());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            let d = b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

// ---------- JSON-RPC 2.0 Stdio MCP Server ----------

pub fn run_mcp_stdio(project_dir: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        if n == 0 {
            break; // EOF
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = handle_raw_line(trimmed, project_dir);
        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| format!("failed serialising JSON-RPC response: {e}"))?;
            writeln!(writer, "{encoded}")
                .map_err(|e| format!("failed writing stdout: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed flushing stdout: {e}"))?;
        }
    }
    Ok(())
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn handle_raw_line(line: &str, project_dir: &Path) -> Option<Value> {
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_err(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC message must be an object",
        ));
    };

    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_err(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: `jsonrpc` must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_err(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing string `method`",
        ));
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and must not elicit a response.
    if id.is_none() || method == "notifications/initialized" {
        return None;
    }
    let req_id = id.unwrap();

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "sig-dsl-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tools_manifest() }))),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(
                    req_id,
                    -32602,
                    "Invalid params: missing tool `name`",
                ));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Some(jsonrpc_err(
                    req_id,
                    -32602,
                    "Invalid params: `arguments` must be an object",
                ));
            }
            match dispatch_tool(name, &args, project_dir) {
                Ok(tool_res) => Some(jsonrpc_ok(req_id, tool_res)),
                Err((code, msg)) => Some(jsonrpc_err(req_id, code, msg)),
            }
        }
        _ => Some(jsonrpc_err(
            req_id,
            -32601,
            format!("Method not found: `{method}`"),
        )),
    }
}

fn tools_manifest() -> Value {
    json!([
        {
            "name": "dsl_check",
            "description": "Validate a JSON document through the strictly ordered 3-stage refusal pipeline (Parse -> Schema -> Semantic) across wake-gate/v1, handoff/v1, peer-handoff/v1, and tool-policy/v1.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["json"],
                "properties": {
                    "json": {
                        "description": "Raw JSON document string (or JSON object) to validate.",
                        "type": ["string", "object"]
                    }
                }
            }
        },
        {
            "name": "dsl_encode_and_sign",
            "description": "Compile a valid JSON document into CRC-protected SDSL binary wire bytes, SIG v7 compact text, wire-decoded human Markdown, and an external-key HMAC-SHA256 receipt (refuses in-project/symlinked keys fail-closed).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["json"],
                "properties": {
                    "json": {
                        "description": "Raw JSON document string (or JSON object) to compile and sign.",
                        "type": ["string", "object"]
                    },
                    "key_path": {
                        "description": "Optional path to an external 0600/0400 HMAC key file outside the project root. Defaults to $SIG_DSL_RECEIPT_KEY or ~/.ilo/sig-dsl-receipt.key.",
                        "type": "string"
                    }
                }
            }
        },
        {
            "name": "dsl_render_human",
            "description": "Decode base64-encoded SDSL binary wire bytes (verifying magic, version, flags, 64-bit encoding_id, and IEEE CRC-32 fail-closed) and render deterministic lossless Markdown.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["wire_b64"],
                "properties": {
                    "wire_b64": {
                        "description": "Standard RFC 4648 base64 encoding of an SDSL binary wire frame.",
                        "type": "string"
                    }
                }
            }
        },
        {
            "name": "dsl_verify_receipt",
            "description": "Verify an external-key HMAC-SHA256 receipt fail-closed against wire_b64 and/or source json.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["receipt"],
                "properties": {
                    "receipt": {
                        "description": "Receipt JSON object or JSON string produced by dsl_encode_and_sign.",
                        "type": ["object", "string"]
                    },
                    "wire_b64": {
                        "description": "Optional base64-encoded SDSL binary wire frame to verify against the receipt.",
                        "type": "string"
                    },
                    "json": {
                        "description": "Optional source JSON string (or object) to verify against the receipt.",
                        "type": ["string", "object"]
                    },
                    "key_path": {
                        "description": "Optional external 0600/0400 HMAC key file path outside the project root.",
                        "type": "string"
                    }
                }
            }
        }
    ])
}

fn wrap_tool_result(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&payload).unwrap();
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": payload,
        "isError": is_error
    })
}

fn extract_json_input(args: &Value, field: &str) -> Result<String, String> {
    match args.get(field) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v @ Value::Object(_)) => {
            serde_json::to_string(v).map_err(|e| format!("failed serialising `{field}`: {e}"))
        }
        Some(_) => Err(format!("`{field}` must be a JSON string or object")),
        None => Err(format!("missing required argument `{field}`")),
    }
}

fn format_check_failure(outcome: &CheckOutcome) -> Value {
    let first = outcome.diagnostics.first();
    json!({
        "ok": false,
        "stage": outcome.failed_stage.map(|s| s.as_str()).unwrap_or("parse"),
        "code": first.map(|d| d.code.as_str()).unwrap_or("DSL-UNKNOWN"),
        "path": first.map(|d| d.path.as_str()).unwrap_or("/"),
        "message": first.map(|d| d.message.as_str()).unwrap_or("validation failed"),
        "fix_hint": first.map(|d| d.fix_hint.as_str()).unwrap_or("Inspect diagnostics and fix the document."),
        "diagnostics": outcome.diagnostics
    })
}

fn dispatch_tool(name: &str, args: &Value, project_dir: &Path) -> Result<Value, (i64, String)> {
    match name {
        "dsl_check" => {
            let raw = match extract_json_input(args, "json") {
                Ok(s) => s,
                Err(msg) => {
                    return Ok(wrap_tool_result(json!({ "ok": false, "error": msg }), true));
                }
            };
            let outcome = check_json(&raw);
            if outcome.ok {
                Ok(wrap_tool_result(
                    json!({
                        "ok": true,
                        "schema_id": outcome.schema_id.unwrap(),
                        "content_digest": outcome.content_digest.unwrap()
                    }),
                    false,
                ))
            } else {
                Ok(wrap_tool_result(format_check_failure(&outcome), true))
            }
        }
        "dsl_encode_and_sign" => {
            let raw = match extract_json_input(args, "json") {
                Ok(s) => s,
                Err(msg) => {
                    return Ok(wrap_tool_result(json!({ "ok": false, "error": msg }), true));
                }
            };
            let key_path = args.get("key_path").and_then(Value::as_str).map(Path::new);
            let key = match resolve_external_key(key_path, project_dir) {
                Ok(k) => k,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": e.to_string() }),
                        true,
                    ));
                }
            };
            let doc = match compile_json(&raw) {
                Ok(d) => d,
                Err(outcome) => {
                    return Ok(wrap_tool_result(format_check_failure(&outcome), true));
                }
            };
            let (receipt, wire) = match sign_receipt(&raw, &key) {
                Ok(pair) => pair,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": e.to_string() }),
                        true,
                    ));
                }
            };
            let decoded = match decode_wire(&wire) {
                Ok(d) => d,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": e.to_string() }),
                        true,
                    ));
                }
            };
            let wire_human = render_human(&decoded);
            let sig_v7_text = encode_sig_text(&doc);
            let wire_b64 = base64_encode(&wire);
            Ok(wrap_tool_result(
                json!({
                    "ok": true,
                    "schema_id": doc.schema_id(),
                    "content_digest": content_digest(&doc),
                    "wire_b64": wire_b64,
                    "wire_bytes": wire.len(),
                    "sig_v7_text": sig_v7_text,
                    "wire_human": wire_human,
                    "receipt": receipt
                }),
                false,
            ))
        }
        "dsl_render_human" => {
            let Some(wire_b64) = args.get("wire_b64").and_then(Value::as_str) else {
                return Ok(wrap_tool_result(
                    json!({ "ok": false, "error": "missing required string argument `wire_b64`" }),
                    true,
                ));
            };
            let raw_bytes = match base64_decode(wire_b64) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": format!("base64 decode error: {e}") }),
                        true,
                    ));
                }
            };
            let doc = match decode_wire(&raw_bytes) {
                Ok(d) => d,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": e.to_string() }),
                        true,
                    ));
                }
            };
            let wire_human = render_human(&doc);
            Ok(wrap_tool_result(
                json!({
                    "ok": true,
                    "schema_id": doc.schema_id(),
                    "content_digest": content_digest(&doc),
                    "wire_bytes": raw_bytes.len(),
                    "wire_human": wire_human
                }),
                false,
            ))
        }
        "dsl_verify_receipt" => {
            let rec_val = match args.get("receipt") {
                Some(Value::String(s)) => match serde_json::from_str::<Receipt>(s) {
                    Ok(r) => r,
                    Err(e) => {
                        return Ok(wrap_tool_result(
                            json!({ "ok": false, "error": format!("invalid receipt JSON string: {e}") }),
                            true,
                        ));
                    }
                },
                Some(v @ Value::Object(_)) => match serde_json::from_value::<Receipt>(v.clone()) {
                    Ok(r) => r,
                    Err(e) => {
                        return Ok(wrap_tool_result(
                            json!({ "ok": false, "error": format!("invalid receipt object: {e}") }),
                            true,
                        ));
                    }
                },
                _ => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": "missing required argument `receipt` (object or JSON string)" }),
                        true,
                    ));
                }
            };

            let key_path = args.get("key_path").and_then(Value::as_str).map(Path::new);
            let key = match resolve_external_key(key_path, project_dir) {
                Ok(k) => k,
                Err(e) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": e.to_string() }),
                        true,
                    ));
                }
            };

            let wire_opt = match args.get("wire_b64") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => match base64_decode(s) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        return Ok(wrap_tool_result(
                            json!({ "ok": false, "error": format!("base64 decode error: {e}") }),
                            true,
                        ));
                    }
                },
                Some(_) => {
                    return Ok(wrap_tool_result(
                        json!({ "ok": false, "error": "`wire_b64` must be a string" }),
                        true,
                    ));
                }
            };

            let json_opt = match args.get("json") {
                None | Some(Value::Null) => None,
                Some(_) => match extract_json_input(args, "json") {
                    Ok(s) => Some(s),
                    Err(e) => {
                        return Ok(wrap_tool_result(
                            json!({ "ok": false, "error": e }),
                            true,
                        ));
                    }
                },
            };

            let verify_res = match (json_opt.as_deref(), wire_opt.as_deref()) {
                (Some(src), Some(wire)) => verify_receipt(&rec_val, src, Some(wire), &key),
                (Some(src), None) => verify_receipt(&rec_val, src, None, &key),
                (None, Some(wire)) => verify_receipt_wire(&rec_val, wire, &key),
                (None, None) => {
                    return Ok(wrap_tool_result(
                        json!({
                            "ok": false,
                            "error": "must provide `wire_b64` and/or `json` to verify receipt"
                        }),
                        true,
                    ));
                }
            };

            match verify_res {
                Ok(()) => Ok(wrap_tool_result(
                    json!({
                        "ok": true,
                        "schema_id": rec_val.schema_id,
                        "content_digest": rec_val.content_digest,
                        "wire_sha256": rec_val.wire_sha256,
                        "policy_digest": rec_val.policy_digest
                    }),
                    false,
                )),
                Err(e) => Ok(wrap_tool_result(
                    json!({ "ok": false, "error": e.to_string() }),
                    true,
                )),
            }
        }
        unknown => Err((-32602, format!("Unknown tool `{unknown}`"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_strict_rejections() {
        for bytes in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 1, 2, 127, 128, 254, 255],
        ] {
            let enc = base64_encode(bytes);
            let dec = base64_decode(&enc).expect("decode valid base64");
            assert_eq!(dec, bytes);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("@@@@").is_err());
        assert!(base64_decode("AA==AAAA").is_err());
        // Non-canonical padding bit set
        assert!(base64_decode("AB==").is_err());
    }
}
