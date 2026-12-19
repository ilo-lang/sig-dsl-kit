use crate::error::{join_pointer, schema_codes, Diagnostic, Stage};
use crate::model::{
    SchemaKind, SCHEMA_HANDOFF_V1, SCHEMA_PEER_HANDOFF_V1, SCHEMA_TOOL_POLICY_V1,
    SCHEMA_WAKE_GATE_V1,
};
use serde_json::{Map, Value};

pub const WAKE_GATE_SCHEMA_JSON: &str = include_str!("../../../schemas/wake-gate.v1.schema.json");
pub const HANDOFF_SCHEMA_JSON: &str = include_str!("../../../schemas/handoff.v1.schema.json");
pub const PEER_HANDOFF_SCHEMA_JSON: &str =
    include_str!("../../../schemas/peer-handoff.v1.schema.json");
pub const TOOL_POLICY_SCHEMA_JSON: &str =
    include_str!("../../../schemas/tool-policy.v1.schema.json");

pub fn schema_json_for(kind: SchemaKind) -> &'static str {
    match kind {
        SchemaKind::WakeGateV1 => WAKE_GATE_SCHEMA_JSON,
        SchemaKind::HandoffV1 => HANDOFF_SCHEMA_JSON,
        SchemaKind::PeerHandoffV1 => PEER_HANDOFF_SCHEMA_JSON,
        SchemaKind::ToolPolicyV1 => TOOL_POLICY_SCHEMA_JSON,
    }
}

/// Stage 2: Strict schema validation against registered `sig-dsl-kit` schemas.
pub fn validate_schema(root: &Value) -> Result<SchemaKind, Vec<Diagnostic>> {
    let Some(obj) = root.as_object() else {
        return Err(vec![Diagnostic::new(
            Stage::Schema,
            schema_codes::ROOT_NOT_OBJECT,
            "/",
            "Top-level JSON value must be an object",
            "Wrap the document in a JSON object `{ \"schema\": \"wake-gate/v1\" | \"handoff/v1\" | \"peer-handoff/v1\" | \"tool-policy/v1\", ... }`.",
        )]);
    };

    let Some(schema_val) = obj.get("schema") else {
        return Err(vec![Diagnostic::new(
            Stage::Schema,
            schema_codes::UNKNOWN_OR_MISSING_SCHEMA,
            "/schema",
            "Missing required `schema` discriminator property",
            "Set `\"schema\"` to `\"wake-gate/v1\"`, `\"handoff/v1\"`, `\"peer-handoff/v1\"`, or `\"tool-policy/v1\"`.",
        )]);
    };

    let Some(schema_str) = schema_val.as_str() else {
        return Err(vec![Diagnostic::new(
            Stage::Schema,
            schema_codes::TYPE_MISMATCH,
            "/schema",
            "`schema` must be a string",
            "Set `\"schema\"` to `\"wake-gate/v1\"`, `\"handoff/v1\"`, `\"peer-handoff/v1\"`, or `\"tool-policy/v1\"`.",
        )]);
    };

    let Some(kind) = SchemaKind::from_str(schema_str) else {
        return Err(vec![Diagnostic::new(
            Stage::Schema,
            schema_codes::UNKNOWN_OR_MISSING_SCHEMA,
            "/schema",
            format!("Unsupported schema `{schema_str}`"),
            format!(
                "Use one of the registered schemas: `{SCHEMA_WAKE_GATE_V1}`, `{SCHEMA_HANDOFF_V1}`, `{SCHEMA_PEER_HANDOFF_V1}`, or `{SCHEMA_TOOL_POLICY_V1}`."
            ),
        )]);
    };

    let mut diags = Vec::new();
    match kind {
        SchemaKind::WakeGateV1 => validate_wake_gate(obj, &mut diags),
        SchemaKind::HandoffV1 => validate_handoff(obj, &mut diags),
        SchemaKind::PeerHandoffV1 => validate_peer_handoff(obj, &mut diags),
        SchemaKind::ToolPolicyV1 => validate_tool_policy(obj, &mut diags),
    }

    if diags.is_empty() {
        Ok(kind)
    } else {
        Err(diags)
    }
}

fn check_allowed_and_required(
    obj: &Map<String, Value>,
    path: &str,
    required: &[&str],
    allowed: &[&str],
    diags: &mut Vec<Diagnostic>,
) {
    for &req in required {
        if !obj.contains_key(req) {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::MISSING_REQUIRED_FIELD,
                join_pointer(path, req),
                format!("Missing required property `{req}`"),
                format!("Add the required `{req}` property to `{}`.", if path.is_empty() { "/" } else { path }),
            ));
        }
    }
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::UNKNOWN_FIELD,
                join_pointer(path, key),
                format!("Unknown property `{key}` is not permitted (`additionalProperties: false`)"),
                format!("Remove `{key}` or use one of the allowed keys: {}.", allowed.join(", ")),
            ));
        }
    }
}

fn check_int_range(
    v: &Value,
    path: &str,
    min: i64,
    max: i64,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(n) = v.as_number() else {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::TYPE_MISMATCH,
            path,
            "Expected an integer",
            format!("Provide a whole integer between {min} and {max}."),
        ));
        return;
    };
    let Some(i) = n.as_i64() else {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::NUMBER_CONSTRAINT,
            path,
            "Expected a whole integer (not a decimal float or out-of-range integer)",
            format!("Provide an integer without a decimal point between {min} and {max}."),
        ));
        return;
    };
    if i < min || i > max {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::NUMBER_CONSTRAINT,
            path,
            format!("Integer {i} is outside allowed range {min}..={max}"),
            format!("Choose an integer between {min} and {max} inclusive."),
        ));
    }
}

fn check_string<'a>(
    v: &'a Value,
    path: &str,
    min_len: usize,
    max_len: usize,
    diags: &mut Vec<Diagnostic>,
) -> Option<&'a str> {
    let Some(s) = v.as_str() else {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::TYPE_MISMATCH,
            path,
            "Expected a string",
            "Provide a JSON string value.",
        ));
        return None;
    };
    let char_len = s.chars().count();
    if char_len < min_len || char_len > max_len {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::STRING_CONSTRAINT,
            path,
            format!("String length {char_len} is outside allowed bounds {min_len}..={max_len}"),
            format!("Adjust the string length to between {min_len} and {max_len} characters."),
        ));
    }
    Some(s)
}

fn check_enum(v: &Value, path: &str, allowed: &[&str], diags: &mut Vec<Diagnostic>) {
    let Some(s) = v.as_str() else {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::TYPE_MISMATCH,
            path,
            "Expected an enum string",
            format!("Use one of: {}.", allowed.join(", ")),
        ));
        return;
    };
    if !allowed.contains(&s) {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::INVALID_ENUM,
            path,
            format!("Value `{s}` is not in allowed enum set [{}]", allowed.join(", ")),
            format!("Replace `{s}` with one of: {}.", allowed.join(", ")),
        ));
    }
}

fn is_lower_id(s: &str, min_len: usize, max_len: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < min_len || bytes.len() > max_len {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_alias(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_channel(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit() || bytes[0] == b'#')
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

fn is_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_task_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

fn is_fact_key(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

fn is_hex_digest(s: &str) -> bool {
    let bytes = s.as_bytes();
    (8..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_policy_subject(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

fn check_scalar(v: &Value, path: &str, diags: &mut Vec<Diagnostic>) {
    if !(v.is_string() || v.is_number() || v.is_boolean()) {
        diags.push(Diagnostic::new(
            Stage::Schema,
            schema_codes::TYPE_MISMATCH,
            path,
            "Expected a scalar value (string, number, or boolean)",
            "Provide a string, finite number, or boolean scalar (null, objects, and nested arrays are disallowed).",
        ));
    }
}

fn check_predicate_value(v: &Value, path: &str, diags: &mut Vec<Diagnostic>) {
    match v {
        Value::String(s) => {
            if s.chars().count() > 160 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    path,
                    "Predicate string value exceeds maximum length of 160 characters",
                    "Shorten the string operand to 160 characters or fewer.",
                ));
            }
        }
        Value::Number(_) | Value::Bool(_) => {}
        Value::Array(items) => {
            if items.is_empty() || items.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    path,
                    format!(
                        "Predicate value list length {} must be between 1 and 16",
                        items.len()
                    ),
                    "Provide between 1 and 16 scalar items in the array.",
                ));
            }
            for (idx, item) in items.iter().enumerate() {
                check_scalar(item, &join_pointer(path, &idx.to_string()), diags);
            }
        }
        _ => {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                path,
                "Predicate `value` must be a string, number, boolean, or non-empty scalar array",
                "Replace with a scalar or scalar array (or omit `value` when `op` is `exists`).",
            ));
        }
    }
}

fn validate_leaf_predicate(obj: &Map<String, Value>, path: &str, allow_and: bool, diags: &mut Vec<Diagnostic>) {
    let allowed: &[&str] = if allow_and {
        &["read", "op", "value", "and"]
    } else {
        &["read", "op", "value"]
    };
    check_allowed_and_required(obj, path, &["read", "op"], allowed, diags);

    if let Some(read) = obj.get("read") {
        check_string(read, &join_pointer(path, "read"), 4, 160, diags);
    }
    if let Some(op) = obj.get("op") {
        check_enum(
            op,
            &join_pointer(path, "op"),
            &["eq", "ne", "gt", "gte", "lt", "lte", "exists", "in", "contains"],
            diags,
        );
    }
    if let Some(val) = obj.get("value") {
        check_predicate_value(val, &join_pointer(path, "value"), diags);
    }
    if allow_and {
        if let Some(and_val) = obj.get("and") {
            let and_path = join_pointer(path, "and");
            let Some(arr) = and_val.as_array() else {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::TYPE_MISMATCH,
                    and_path,
                    "`when.and` must be an array of predicates",
                    "Provide an array of 0 to 4 leaf predicate objects.",
                ));
                return;
            };
            if arr.len() > 4 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    &and_path,
                    format!("`when.and` has {} items; maximum allowed is 4", arr.len()),
                    "Limit `when.and` to at most 4 conjunction predicates.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let item_path = join_pointer(&and_path, &idx.to_string());
                if let Some(item_obj) = item.as_object() {
                    validate_leaf_predicate(item_obj, &item_path, false, diags);
                } else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        item_path,
                        "Each `when.and` entry must be a predicate object",
                        "Provide `{ \"read\": \"...\", \"op\": \"...\", \"value\": ... }`.",
                    ));
                }
            }
        }
    }
}

fn validate_wake_gate(obj: &Map<String, Value>, diags: &mut Vec<Diagnostic>) {
    check_allowed_and_required(
        obj,
        "",
        &[
            "schema",
            "id",
            "version",
            "event_source",
            "when",
            "quiet_window_s",
            "extract",
            "emit",
        ],
        &[
            "schema",
            "id",
            "version",
            "description",
            "comment",
            "event_source",
            "when",
            "quiet_window_s",
            "extract",
            "emit",
        ],
        diags,
    );

    if let Some(id) = obj.get("id") {
        if let Some(s) = check_string(id, "/id", 2, 64, diags) {
            if !is_lower_id(s, 2, 64) {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    "/id",
                    format!("Rule id `{s}` does not match pattern `^[a-z][a-z0-9_-]{{1,63}}$`"),
                    "Use a lowercase identifier starting with a-z containing only a-z, 0-9, `_`, or `-`.",
                ));
            }
        }
    }
    if let Some(ver) = obj.get("version") {
        check_int_range(ver, "/version", 1, 10000, diags);
    }
    if let Some(desc) = obj.get("description") {
        check_string(desc, "/description", 1, 256, diags);
    }
    if let Some(comment) = obj.get("comment") {
        check_string(comment, "/comment", 1, 256, diags);
    }
    if let Some(src) = obj.get("event_source") {
        check_enum(
            src,
            "/event_source",
            &["sensor", "peer", "timer", "webhook", "system"],
            diags,
        );
    }
    if let Some(when) = obj.get("when") {
        if let Some(when_obj) = when.as_object() {
            validate_leaf_predicate(when_obj, "/when", true, diags);
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/when",
                "`when` must be a predicate object",
                "Set `when` to `{ \"read\": \"...\", \"op\": \"...\", \"value\": ... }`.",
            ));
        }
    }
    if let Some(qw) = obj.get("quiet_window_s") {
        check_int_range(qw, "/quiet_window_s", 0, 86400, diags);
    }
    if let Some(ext) = obj.get("extract") {
        if let Some(arr) = ext.as_array() {
            if arr.is_empty() || arr.len() > 12 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/extract",
                    format!("`extract` length {} must be between 1 and 12", arr.len()),
                    "Include at least 1 and at most 12 extraction entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let item_path = join_pointer("/extract", &idx.to_string());
                let Some(item_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        item_path,
                        "Each `extract` entry must be an object",
                        "Provide `{ \"as\": \"field_alias\", \"read\": \"payload.field\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    item_obj,
                    &item_path,
                    &["as", "read"],
                    &["as", "read", "default"],
                    diags,
                );
                if let Some(alias) = item_obj.get("as") {
                    let p = join_pointer(&item_path, "as");
                    if let Some(s) = check_string(alias, &p, 1, 32, diags) {
                        if !is_alias(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                p,
                                format!("Extract alias `{s}` must match `^[a-z][a-z0-9_]{{0,31}}$`"),
                                "Use a lowercase snake_case identifier for `as`.",
                            ));
                        }
                    }
                }
                if let Some(read) = item_obj.get("read") {
                    check_string(read, &join_pointer(&item_path, "read"), 4, 160, diags);
                }
                if let Some(def) = item_obj.get("default") {
                    check_scalar(def, &join_pointer(&item_path, "default"), diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/extract",
                "`extract` must be an array",
                "Provide a non-empty array of `{ \"as\": ..., \"read\": ... }` objects.",
            ));
        }
    }
    if let Some(emit) = obj.get("emit") {
        let Some(emit_obj) = emit.as_object() else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/emit",
                "`emit` must be an object",
                "Provide `{ \"action\": ..., \"severity\": ... }`.",
            ));
            return;
        };
        check_allowed_and_required(
            emit_obj,
            "/emit",
            &["action", "severity"],
            &["action", "severity", "channel", "tags"],
            diags,
        );
        if let Some(act) = emit_obj.get("action") {
            check_enum(
                act,
                "/emit/action",
                &["wake_agent", "log_only", "notify_human", "escalate", "drop"],
                diags,
            );
        }
        if let Some(sev) = emit_obj.get("severity") {
            check_enum(
                sev,
                "/emit/severity",
                &["info", "low", "medium", "high", "critical"],
                diags,
            );
        }
        if let Some(ch) = emit_obj.get("channel") {
            if let Some(s) = check_string(ch, "/emit/channel", 1, 64, diags) {
                if !is_channel(s) {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::STRING_CONSTRAINT,
                        "/emit/channel",
                        format!("Channel `{s}` does not match `^[a-z0-9#][a-z0-9._:/-]{{0,63}}$`"),
                        "Use lowercase alphanumeric channel identifiers such as `agent:triage` or `#ops`.",
                    ));
                }
            }
        }
        if let Some(tags) = emit_obj.get("tags") {
            if let Some(arr) = tags.as_array() {
                if arr.len() > 8 {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::ARRAY_LENGTH,
                        "/emit/tags",
                        format!("`emit.tags` length {} exceeds maximum of 8", arr.len()),
                        "Provide at most 8 tags.",
                    ));
                }
                for (idx, tag) in arr.iter().enumerate() {
                    let p = join_pointer("/emit/tags", &idx.to_string());
                    if let Some(s) = check_string(tag, &p, 1, 32, diags) {
                        if !is_tag(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                p,
                                format!("Tag `{s}` must match `^[a-z0-9_-]{{1,32}}$`"),
                                "Use lowercase letters, digits, `_`, or `-` for tags.",
                            ));
                        }
                    }
                }
            } else {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::TYPE_MISMATCH,
                    "/emit/tags",
                    "`emit.tags` must be an array of strings",
                    "Provide an array of up to 8 lowercase tag strings.",
                ));
            }
        }
    }
}

fn validate_handoff(obj: &Map<String, Value>, diags: &mut Vec<Diagnostic>) {
    check_allowed_and_required(
        obj,
        "",
        &[
            "schema",
            "id",
            "version",
            "task",
            "status",
            "facts",
            "decisions",
            "blockers",
            "files",
            "checks",
        ],
        &[
            "schema",
            "id",
            "version",
            "comment",
            "task",
            "status",
            "facts",
            "decisions",
            "blockers",
            "files",
            "checks",
        ],
        diags,
    );

    if let Some(id) = obj.get("id") {
        if let Some(s) = check_string(id, "/id", 2, 64, diags) {
            if !is_lower_id(s, 2, 64) {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    "/id",
                    format!("Handoff id `{s}` does not match `^[a-z][a-z0-9_-]{{1,63}}$`"),
                    "Use a lowercase identifier starting with a-z containing only a-z, 0-9, `_`, or `-`.",
                ));
            }
        }
    }
    if let Some(ver) = obj.get("version") {
        check_int_range(ver, "/version", 1, 10000, diags);
    }
    if let Some(comment) = obj.get("comment") {
        check_string(comment, "/comment", 1, 256, diags);
    }
    if let Some(task) = obj.get("task") {
        if let Some(t_obj) = task.as_object() {
            check_allowed_and_required(
                t_obj,
                "/task",
                &["id", "title", "from_agent", "to_agent", "next_action"],
                &["id", "title", "from_agent", "to_agent", "next_action"],
                diags,
            );
            if let Some(tid) = t_obj.get("id") {
                if let Some(s) = check_string(tid, "/task/id", 1, 64, diags) {
                    if !is_task_id(s) {
                        diags.push(Diagnostic::new(
                            Stage::Schema,
                            schema_codes::STRING_CONSTRAINT,
                            "/task/id",
                            format!("Task id `{s}` does not match `^[A-Za-z0-9][A-Za-z0-9._:/-]{{0,63}}$`"),
                            "Use an alphanumeric task id such as `TASK-104` or `sprint/track3`.",
                        ));
                    }
                }
            }
            if let Some(title) = t_obj.get("title") {
                check_string(title, "/task/title", 1, 160, diags);
            }
            if let Some(from) = t_obj.get("from_agent") {
                check_string(from, "/task/from_agent", 1, 64, diags);
            }
            if let Some(to) = t_obj.get("to_agent") {
                check_string(to, "/task/to_agent", 1, 64, diags);
            }
            if let Some(next) = t_obj.get("next_action") {
                check_string(next, "/task/next_action", 1, 200, diags);
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/task",
                "`task` must be an object",
                "Provide `{ \"id\", \"title\", \"from_agent\", \"to_agent\", \"next_action\" }`.",
            ));
        }
    }
    if let Some(status) = obj.get("status") {
        check_enum(
            status,
            "/status",
            &["in_progress", "blocked", "ready_for_review", "done", "failed"],
            diags,
        );
    }

    if let Some(facts) = obj.get("facts") {
        if let Some(arr) = facts.as_array() {
            if arr.is_empty() || arr.len() > 32 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/facts",
                    format!("`facts` length {} must be between 1 and 32", arr.len()),
                    "Provide between 1 and 32 typed fact objects.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/facts", &idx.to_string());
                let Some(f_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each fact must be an object",
                        "Provide `{ \"key\": \"...\", \"value\": <scalar> }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    f_obj,
                    &p,
                    &["key", "value"],
                    &["key", "value", "status", "supersedes"],
                    diags,
                );
                if let Some(key) = f_obj.get("key") {
                    let kp = join_pointer(&p, "key");
                    if let Some(s) = check_string(key, &kp, 1, 64, diags) {
                        if !is_fact_key(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                kp,
                                format!("Fact key `{s}` does not match `^[a-z][a-z0-9_.-]{{0,63}}$`"),
                                "Use a lowercase fact key starting with a-z (letters, digits, `_`, `.`, `-`).",
                            ));
                        }
                    }
                }
                if let Some(val) = f_obj.get("value") {
                    check_scalar(val, &join_pointer(&p, "value"), diags);
                }
                if let Some(st) = f_obj.get("status") {
                    check_enum(
                        st,
                        &join_pointer(&p, "status"),
                        &["active", "superseded", "refuted"],
                        diags,
                    );
                }
                if let Some(sup) = f_obj.get("supersedes") {
                    let sp = join_pointer(&p, "supersedes");
                    if let Some(s) = check_string(sup, &sp, 1, 64, diags) {
                        if !is_fact_key(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                sp,
                                format!("Fact `supersedes` target `{s}` does not match `^[a-z][a-z0-9_.-]{{0,63}}$`"),
                                "Reference a valid lowercase fact key.",
                            ));
                        }
                    }
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/facts",
                "`facts` must be an array",
                "Provide an array of 1..32 typed fact objects.",
            ));
        }
    }

    if let Some(decisions) = obj.get("decisions") {
        if let Some(arr) = decisions.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/decisions",
                    format!("`decisions` length {} exceeds maximum of 16", arr.len()),
                    "Limit `decisions` to at most 16 items.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/decisions", &idx.to_string());
                let Some(d_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each decision must be an object",
                        "Provide `{ \"id\", \"summary\", \"status\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    d_obj,
                    &p,
                    &["id", "summary", "status"],
                    &["id", "summary", "status", "rationale"],
                    diags,
                );
                if let Some(did) = d_obj.get("id") {
                    let dp = join_pointer(&p, "id");
                    if let Some(s) = check_string(did, &dp, 1, 32, diags) {
                        if !is_lower_id(s, 1, 32) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                dp,
                                format!("Decision id `{s}` must match `^[a-z][a-z0-9_-]{{0,31}}$`"),
                                "Use a lowercase decision id such as `d1` or `use-varints`.",
                            ));
                        }
                    }
                }
                if let Some(summary) = d_obj.get("summary") {
                    check_string(summary, &join_pointer(&p, "summary"), 1, 200, diags);
                }
                if let Some(status) = d_obj.get("status") {
                    check_enum(
                        status,
                        &join_pointer(&p, "status"),
                        &["accepted", "rejected", "superseded", "deferred"],
                        diags,
                    );
                }
                if let Some(rat) = d_obj.get("rationale") {
                    check_string(rat, &join_pointer(&p, "rationale"), 1, 200, diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/decisions",
                "`decisions` must be an array",
                "Provide an array (possibly empty) of decision objects.",
            ));
        }
    }

    if let Some(blockers) = obj.get("blockers") {
        if let Some(arr) = blockers.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/blockers",
                    format!("`blockers` length {} exceeds maximum of 16", arr.len()),
                    "Limit `blockers` to at most 16 items.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/blockers", &idx.to_string());
                let Some(b_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each blocker must be an object",
                        "Provide `{ \"id\", \"summary\", \"severity\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    b_obj,
                    &p,
                    &["id", "summary", "severity"],
                    &["id", "summary", "severity", "owner", "resolved"],
                    diags,
                );
                if let Some(bid) = b_obj.get("id") {
                    let bp = join_pointer(&p, "id");
                    if let Some(s) = check_string(bid, &bp, 1, 32, diags) {
                        if !is_lower_id(s, 1, 32) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                bp,
                                format!("Blocker id `{s}` must match `^[a-z][a-z0-9_-]{{0,31}}$`"),
                                "Use a lowercase blocker id such as `b1` or `missing-token`.",
                            ));
                        }
                    }
                }
                if let Some(summary) = b_obj.get("summary") {
                    check_string(summary, &join_pointer(&p, "summary"), 1, 200, diags);
                }
                if let Some(sev) = b_obj.get("severity") {
                    check_enum(
                        sev,
                        &join_pointer(&p, "severity"),
                        &["low", "medium", "high", "critical"],
                        diags,
                    );
                }
                if let Some(owner) = b_obj.get("owner") {
                    check_string(owner, &join_pointer(&p, "owner"), 1, 64, diags);
                }
                if let Some(res) = b_obj.get("resolved") {
                    if !res.is_boolean() {
                        diags.push(Diagnostic::new(
                            Stage::Schema,
                            schema_codes::TYPE_MISMATCH,
                            join_pointer(&p, "resolved"),
                            "`resolved` must be a boolean",
                            "Set `resolved` to `true` or `false` (or omit to default to `false`).",
                        ));
                    }
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/blockers",
                "`blockers` must be an array",
                "Provide an array (possibly empty) of blocker objects.",
            ));
        }
    }

    if let Some(files) = obj.get("files") {
        if let Some(arr) = files.as_array() {
            if arr.len() > 32 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/files",
                    format!("`files` length {} exceeds maximum of 32", arr.len()),
                    "Limit `files` to at most 32 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/files", &idx.to_string());
                let Some(f_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each file entry must be an object",
                        "Provide `{ \"path\": \"relative/path\", \"action\": \"modified\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    f_obj,
                    &p,
                    &["path", "action"],
                    &["path", "action", "digest"],
                    diags,
                );
                if let Some(fp) = f_obj.get("path") {
                    check_string(fp, &join_pointer(&p, "path"), 1, 200, diags);
                }
                if let Some(act) = f_obj.get("action") {
                    check_enum(
                        act,
                        &join_pointer(&p, "action"),
                        &["read", "created", "modified", "deleted", "keep"],
                        diags,
                    );
                }
                if let Some(dig) = f_obj.get("digest") {
                    let dp = join_pointer(&p, "digest");
                    if let Some(s) = check_string(dig, &dp, 8, 64, diags) {
                        if !is_hex_digest(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                dp,
                                format!("Digest `{s}` must be 8..64 lowercase hexadecimal characters"),
                                "Provide a lowercase hex SHA-256 digest or 8+ char prefix.",
                            ));
                        }
                    }
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/files",
                "`files` must be an array",
                "Provide an array (possibly empty) of file objects.",
            ));
        }
    }

    if let Some(checks) = obj.get("checks") {
        if let Some(arr) = checks.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/checks",
                    format!("`checks` length {} exceeds maximum of 16", arr.len()),
                    "Limit `checks` to at most 16 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/checks", &idx.to_string());
                let Some(c_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each check entry must be an object",
                        "Provide `{ \"name\": \"cargo-test\", \"outcome\": \"pass\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    c_obj,
                    &p,
                    &["name", "outcome"],
                    &["name", "outcome", "detail"],
                    diags,
                );
                if let Some(name) = c_obj.get("name") {
                    check_string(name, &join_pointer(&p, "name"), 1, 64, diags);
                }
                if let Some(outcome) = c_obj.get("outcome") {
                    check_enum(
                        outcome,
                        &join_pointer(&p, "outcome"),
                        &["pass", "fail", "skip", "pending"],
                        diags,
                    );
                }
                if let Some(detail) = c_obj.get("detail") {
                    check_string(detail, &join_pointer(&p, "detail"), 1, 160, diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/checks",
                "`checks` must be an array",
                "Provide an array (possibly empty) of verification check objects.",
            ));
        }
    }
}

fn validate_peer_handoff(obj: &Map<String, Value>, diags: &mut Vec<Diagnostic>) {
    check_allowed_and_required(
        obj,
        "",
        &[
            "schema",
            "id",
            "from_session",
            "to_session",
            "status",
            "active_facts",
            "superseded_claims",
            "decisions",
            "open_blockers",
            "verified_files",
            "next_actions",
        ],
        &[
            "schema",
            "id",
            "comment",
            "from_session",
            "to_session",
            "status",
            "active_facts",
            "superseded_claims",
            "decisions",
            "open_blockers",
            "verified_files",
            "next_actions",
        ],
        diags,
    );

    if let Some(id) = obj.get("id") {
        if let Some(s) = check_string(id, "/id", 2, 64, diags) {
            if !is_lower_id(s, 2, 64) {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    "/id",
                    format!("Peer handoff id `{s}` does not match `^[a-z][a-z0-9_-]{{1,63}}$`"),
                    "Use a lowercase identifier starting with a-z containing only a-z, 0-9, `_`, or `-`.",
                ));
            }
        }
    }
    if let Some(comment) = obj.get("comment") {
        check_string(comment, "/comment", 1, 256, diags);
    }
    if let Some(from) = obj.get("from_session") {
        check_string(from, "/from_session", 1, 64, diags);
    }
    if let Some(to) = obj.get("to_session") {
        check_string(to, "/to_session", 1, 64, diags);
    }
    if let Some(status) = obj.get("status") {
        check_enum(
            status,
            "/status",
            &["in_progress", "blocked", "done", "handoff"],
            diags,
        );
    }

    if let Some(af) = obj.get("active_facts") {
        if let Some(arr) = af.as_array() {
            if arr.is_empty() || arr.len() > 32 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/active_facts",
                    format!("`active_facts` length {} must be between 1 and 32", arr.len()),
                    "Provide between 1 and 32 authoritative active fact objects.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/active_facts", &idx.to_string());
                let Some(f_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `active_facts` entry must be an object",
                        "Provide `{ \"key\": \"...\", \"value\": <scalar>, \"source\": \"...\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    f_obj,
                    &p,
                    &["key", "value", "source"],
                    &["key", "value", "source"],
                    diags,
                );
                if let Some(key) = f_obj.get("key") {
                    let kp = join_pointer(&p, "key");
                    if let Some(s) = check_string(key, &kp, 1, 64, diags) {
                        if !is_fact_key(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                kp,
                                format!("Fact key `{s}` does not match `^[a-z][a-z0-9_.-]{{0,63}}$`"),
                                "Use a lowercase fact key starting with a-z (letters, digits, `_`, `.`, `-`).",
                            ));
                        }
                    }
                }
                if let Some(val) = f_obj.get("value") {
                    check_scalar(val, &join_pointer(&p, "value"), diags);
                }
                if let Some(src) = f_obj.get("source") {
                    check_string(src, &join_pointer(&p, "source"), 1, 128, diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/active_facts",
                "`active_facts` must be an array",
                "Provide an array of 1..32 active fact objects.",
            ));
        }
    }

    if let Some(sc) = obj.get("superseded_claims") {
        if let Some(arr) = sc.as_array() {
            if arr.len() > 32 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/superseded_claims",
                    format!("`superseded_claims` length {} exceeds maximum of 32", arr.len()),
                    "Limit `superseded_claims` to at most 32 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/superseded_claims", &idx.to_string());
                let Some(c_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `superseded_claims` entry must be an object",
                        "Provide `{ \"key\", \"value\", \"disposition\", \"reason\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    c_obj,
                    &p,
                    &["key", "value", "disposition", "reason"],
                    &["key", "value", "disposition", "reason", "replaced_by"],
                    diags,
                );
                if let Some(key) = c_obj.get("key") {
                    let kp = join_pointer(&p, "key");
                    if let Some(s) = check_string(key, &kp, 1, 64, diags) {
                        if !is_fact_key(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                kp,
                                format!("Claim key `{s}` does not match `^[a-z][a-z0-9_.-]{{0,63}}$`"),
                                "Use a lowercase claim key starting with a-z.",
                            ));
                        }
                    }
                }
                if let Some(val) = c_obj.get("value") {
                    check_scalar(val, &join_pointer(&p, "value"), diags);
                }
                if let Some(disp) = c_obj.get("disposition") {
                    check_enum(
                        disp,
                        &join_pointer(&p, "disposition"),
                        &["superseded", "refuted"],
                        diags,
                    );
                }
                if let Some(reason) = c_obj.get("reason") {
                    check_string(reason, &join_pointer(&p, "reason"), 1, 200, diags);
                }
                if let Some(rep) = c_obj.get("replaced_by") {
                    let rp = join_pointer(&p, "replaced_by");
                    if let Some(s) = check_string(rep, &rp, 1, 64, diags) {
                        if !is_fact_key(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                rp,
                                format!("`replaced_by` key `{s}` does not match `^[a-z][a-z0-9_.-]{{0,63}}$`"),
                                "Reference a valid lowercase fact key in `active_facts`.",
                            ));
                        }
                    }
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/superseded_claims",
                "`superseded_claims` must be an array",
                "Provide an array (possibly empty) of superseded or refuted claim objects.",
            ));
        }
    }

    if let Some(decisions) = obj.get("decisions") {
        if let Some(arr) = decisions.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/decisions",
                    format!("`decisions` length {} exceeds maximum of 16", arr.len()),
                    "Limit `decisions` to at most 16 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/decisions", &idx.to_string());
                let Some(d_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `decisions` entry must be an object",
                        "Provide `{ \"id\", \"summary\", \"status\", \"rationale\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    d_obj,
                    &p,
                    &["id", "summary", "status", "rationale"],
                    &["id", "summary", "status", "rationale"],
                    diags,
                );
                if let Some(did) = d_obj.get("id") {
                    let dp = join_pointer(&p, "id");
                    if let Some(s) = check_string(did, &dp, 1, 32, diags) {
                        if !is_lower_id(s, 1, 32) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                dp,
                                format!("Decision id `{s}` must match `^[a-z][a-z0-9_-]{{0,31}}$`"),
                                "Use a lowercase decision id such as `d1` or `keep-crc`.",
                            ));
                        }
                    }
                }
                if let Some(summary) = d_obj.get("summary") {
                    check_string(summary, &join_pointer(&p, "summary"), 1, 200, diags);
                }
                if let Some(status) = d_obj.get("status") {
                    check_enum(
                        status,
                        &join_pointer(&p, "status"),
                        &["accepted", "rejected"],
                        diags,
                    );
                }
                if let Some(rat) = d_obj.get("rationale") {
                    check_string(rat, &join_pointer(&p, "rationale"), 1, 200, diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/decisions",
                "`decisions` must be an array",
                "Provide an array (possibly empty) of decision objects.",
            ));
        }
    }

    if let Some(blockers) = obj.get("open_blockers") {
        if let Some(arr) = blockers.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/open_blockers",
                    format!("`open_blockers` length {} exceeds maximum of 16", arr.len()),
                    "Limit `open_blockers` to at most 16 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/open_blockers", &idx.to_string());
                let Some(b_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `open_blockers` entry must be an object",
                        "Provide `{ \"id\", \"summary\", \"resolved\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    b_obj,
                    &p,
                    &["id", "summary", "resolved"],
                    &["id", "summary", "resolved", "owner"],
                    diags,
                );
                if let Some(bid) = b_obj.get("id") {
                    let bp = join_pointer(&p, "id");
                    if let Some(s) = check_string(bid, &bp, 1, 32, diags) {
                        if !is_lower_id(s, 1, 32) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                bp,
                                format!("Blocker id `{s}` must match `^[a-z][a-z0-9_-]{{0,31}}$`"),
                                "Use a lowercase blocker id such as `b1` or `tls-cert`.",
                            ));
                        }
                    }
                }
                if let Some(summary) = b_obj.get("summary") {
                    check_string(summary, &join_pointer(&p, "summary"), 1, 200, diags);
                }
                if let Some(res) = b_obj.get("resolved") {
                    if !res.is_boolean() {
                        diags.push(Diagnostic::new(
                            Stage::Schema,
                            schema_codes::TYPE_MISMATCH,
                            join_pointer(&p, "resolved"),
                            "`resolved` must be a boolean",
                            "Set `resolved` to `true` (resolved) or `false` (still open).",
                        ));
                    }
                }
                if let Some(owner) = b_obj.get("owner") {
                    check_string(owner, &join_pointer(&p, "owner"), 1, 64, diags);
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/open_blockers",
                "`open_blockers` must be an array",
                "Provide an array (possibly empty) of blocker objects.",
            ));
        }
    }

    if let Some(files) = obj.get("verified_files") {
        if let Some(arr) = files.as_array() {
            if arr.len() > 32 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/verified_files",
                    format!("`verified_files` length {} exceeds maximum of 32", arr.len()),
                    "Limit `verified_files` to at most 32 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/verified_files", &idx.to_string());
                let Some(f_obj) = item.as_object() else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `verified_files` entry must be an object",
                        "Provide `{ \"path\": \"relative/file\", \"sha256_prefix\"?: \"...\", \"check_status\"?: \"pass\" }`.",
                    ));
                    continue;
                };
                check_allowed_and_required(
                    f_obj,
                    &p,
                    &["path"],
                    &["path", "sha256_prefix", "check_status"],
                    diags,
                );
                if let Some(fp) = f_obj.get("path") {
                    check_string(fp, &join_pointer(&p, "path"), 1, 200, diags);
                }
                if let Some(sha) = f_obj.get("sha256_prefix") {
                    let sp = join_pointer(&p, "sha256_prefix");
                    if let Some(s) = check_string(sha, &sp, 8, 64, diags) {
                        if !is_hex_digest(s) {
                            diags.push(Diagnostic::new(
                                Stage::Schema,
                                schema_codes::STRING_CONSTRAINT,
                                sp,
                                format!("`sha256_prefix` `{s}` must be 8..64 lowercase hexadecimal characters"),
                                "Provide a lowercase hex SHA-256 digest or 8+ character prefix.",
                            ));
                        }
                    }
                }
                if let Some(cs) = f_obj.get("check_status") {
                    check_enum(
                        cs,
                        &join_pointer(&p, "check_status"),
                        &["pass", "fail", "pending", "verified"],
                        diags,
                    );
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/verified_files",
                "`verified_files` must be an array",
                "Provide an array (possibly empty) of verified file objects.",
            ));
        }
    }

    if let Some(actions) = obj.get("next_actions") {
        if let Some(arr) = actions.as_array() {
            if arr.len() > 12 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/next_actions",
                    format!("`next_actions` length {} exceeds maximum of 12", arr.len()),
                    "Limit `next_actions` to at most 12 entries.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                check_string(item, &join_pointer("/next_actions", &idx.to_string()), 1, 200, diags);
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/next_actions",
                "`next_actions` must be an array of strings",
                "Provide an array of ordered next-step strings.",
            ));
        }
    }
}

fn validate_tool_policy(obj: &Map<String, Value>, diags: &mut Vec<Diagnostic>) {
    check_allowed_and_required(
        obj,
        "",
        &[
            "schema",
            "id",
            "subject",
            "allow_hosts",
            "allow_paths",
            "allow_commands",
            "max_steps",
            "max_tokens",
            "rate_per_min",
            "audit_filters",
            "on_violation",
        ],
        &[
            "schema",
            "id",
            "description",
            "comment",
            "subject",
            "allow_hosts",
            "allow_paths",
            "allow_commands",
            "max_steps",
            "max_tokens",
            "rate_per_min",
            "audit_filters",
            "on_violation",
        ],
        diags,
    );

    if let Some(id) = obj.get("id") {
        if let Some(s) = check_string(id, "/id", 2, 64, diags) {
            if !is_lower_id(s, 2, 64) {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    "/id",
                    format!("Policy id `{s}` does not match `^[a-z][a-z0-9_-]{{1,63}}$`"),
                    "Use a lowercase identifier starting with a-z containing only a-z, 0-9, `_`, or `-`.",
                ));
            }
        }
    }
    if let Some(desc) = obj.get("description") {
        check_string(desc, "/description", 1, 256, diags);
    }
    if let Some(comment) = obj.get("comment") {
        check_string(comment, "/comment", 1, 256, diags);
    }
    if let Some(subj) = obj.get("subject") {
        if let Some(s) = check_string(subj, "/subject", 1, 64, diags) {
            if !is_policy_subject(s) {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::STRING_CONSTRAINT,
                    "/subject",
                    format!("Subject `{s}` does not match `^[a-z0-9][a-z0-9._:@/-]{{0,63}}$`"),
                    "Use a lowercase principal identifier such as `agent:ci-runner` or `role:verifier`.",
                ));
            }
        }
    }

    for (field, max_item_len) in [
        ("allow_hosts", 128usize),
        ("allow_paths", 200usize),
        ("allow_commands", 64usize),
    ] {
        let ptr = join_pointer("", field);
        if let Some(v) = obj.get(field) {
            if let Some(arr) = v.as_array() {
                if arr.len() > 32 {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::ARRAY_LENGTH,
                        &ptr,
                        format!("`{field}` length {} exceeds maximum of 32", arr.len()),
                        format!("Limit `{field}` to at most 32 entries."),
                    ));
                }
                for (idx, item) in arr.iter().enumerate() {
                    check_string(
                        item,
                        &join_pointer(&ptr, &idx.to_string()),
                        1,
                        max_item_len,
                        diags,
                    );
                }
            } else {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::TYPE_MISMATCH,
                    &ptr,
                    format!("`{field}` must be an array of strings"),
                    format!("Provide an array (possibly empty) of strings for `{field}`."),
                ));
            }
        }
    }

    if let Some(v) = obj.get("max_steps") {
        check_int_range(v, "/max_steps", 1, 10000, diags);
    }
    if let Some(v) = obj.get("max_tokens") {
        check_int_range(v, "/max_tokens", 1, 1_000_000, diags);
    }
    if let Some(v) = obj.get("rate_per_min") {
        check_int_range(v, "/rate_per_min", 1, 1000, diags);
    }

    if let Some(af) = obj.get("audit_filters") {
        if let Some(arr) = af.as_array() {
            if arr.len() > 16 {
                diags.push(Diagnostic::new(
                    Stage::Schema,
                    schema_codes::ARRAY_LENGTH,
                    "/audit_filters",
                    format!("`audit_filters` length {} exceeds maximum of 16", arr.len()),
                    "Limit `audit_filters` to at most 16 predicates.",
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let p = join_pointer("/audit_filters", &idx.to_string());
                if let Some(item_obj) = item.as_object() {
                    validate_leaf_predicate(item_obj, &p, false, diags);
                } else {
                    diags.push(Diagnostic::new(
                        Stage::Schema,
                        schema_codes::TYPE_MISMATCH,
                        p,
                        "Each `audit_filters` entry must be a predicate object",
                        "Provide `{ \"read\": \"...\", \"op\": \"...\", \"value\"?: ... }`.",
                    ));
                }
            }
        } else {
            diags.push(Diagnostic::new(
                Stage::Schema,
                schema_codes::TYPE_MISMATCH,
                "/audit_filters",
                "`audit_filters` must be an array of predicates",
                "Provide an array (possibly empty) of bounded predicate objects.",
            ));
        }
    }

    if let Some(ov) = obj.get("on_violation") {
        check_enum(ov, "/on_violation", &["deny", "alert", "halt"], diags);
    }
}
