use crate::error::{join_pointer, semantic_codes, Diagnostic, Stage};
use crate::model::{
    BlockerItem, CheckItem, CheckOutcomeKind, DecisionItem, DecisionStatus, Document, EmitAction,
    EmitSpec, EventSource, ExtractItem, FactItem, FactStatus, FileAction, FileItem, HandoffDoc,
    HandoffStatus, LeafPredicate, PredicateOp, PredicateValue, Scalar, SchemaKind, Severity,
    TaskSpec, WakeGateDoc, WhenClause,
};
use crate::read::{parse_read, ReadStep};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// Stage 3: Semantic validation and typed AST construction.
///
/// Assumes Stage 2 (`validate_schema`) has already succeeded.
pub fn validate_semantic(kind: SchemaKind, root: &Value) -> Result<Document, Vec<Diagnostic>> {
    let obj = root.as_object().expect("Stage 2 verified root object");
    match kind {
        SchemaKind::WakeGateV1 => validate_wake_gate_semantic(obj).map(Document::WakeGate),
        SchemaKind::HandoffV1 => validate_handoff_semantic(obj).map(Document::Handoff),
    }
}

fn parse_predicate_value(v: &Value) -> PredicateValue {
    match v {
        Value::Array(items) => PredicateValue::List(
            items
                .iter()
                .map(|i| Scalar::from_json(i).expect("Stage 2 verified scalar"))
                .collect(),
        ),
        other => PredicateValue::Scalar(Scalar::from_json(other).expect("Stage 2 verified scalar")),
    }
}

fn check_leaf_predicate(
    obj: &Map<String, Value>,
    path: &str,
    diags: &mut Vec<Diagnostic>,
) -> Option<LeafPredicate> {
    let read_str = obj.get("read").and_then(Value::as_str).unwrap();
    let op_str = obj.get("op").and_then(Value::as_str).unwrap();
    let op = PredicateOp::from_str(op_str).unwrap();
    let val = obj.get("value").map(parse_predicate_value);

    let read_path_ptr = join_pointer(path, "read");
    let read = match parse_read(read_str, &read_path_ptr) {
        Ok(r) => Some(r),
        Err(d) => {
            diags.push(d);
            None
        }
    };

    // Check op/value semantic compatibility.
    let val_ptr = join_pointer(path, "value");
    match op {
        PredicateOp::Exists => {
            if val.is_some() {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    "Operator `exists` must not include a `value` field",
                    "Omit `value` when using `\"op\": \"exists\"`, or use `.exists()` with `\"op\": \"eq\"` and a boolean `value`.",
                ));
            }
        }
        PredicateOp::Eq | PredicateOp::Ne => match &val {
            Some(PredicateValue::Scalar(_)) => {}
            Some(PredicateValue::List(_)) => {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    format!("Operator `{}` requires a scalar `value`, not an array", op.as_str()),
                    "Provide a string, number, or boolean scalar, or switch `op` to `in`.",
                ));
            }
            None => {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    format!("Operator `{}` requires a `value` operand", op.as_str()),
                    "Provide a scalar `value` (string, number, or boolean).",
                ));
            }
        },
        PredicateOp::Gt | PredicateOp::Gte | PredicateOp::Lt | PredicateOp::Lte => match &val {
            Some(PredicateValue::Scalar(Scalar::Int(_) | Scalar::Float(_))) => {}
            _ => {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    format!("Numeric comparison operator `{}` requires a numeric `value`", op.as_str()),
                    "Set `value` to a finite integer or floating-point number.",
                ));
            }
        },
        PredicateOp::In => match &val {
            Some(PredicateValue::List(items)) if !items.is_empty() => {}
            _ => {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    "Operator `in` requires a non-empty array of scalar values",
                    "Set `value` to an array of 1..16 scalars, e.g. `[\"motion\", \"thermal\"]`.",
                ));
            }
        },
        PredicateOp::Contains => match &val {
            Some(PredicateValue::Scalar(Scalar::Str(s))) if !s.is_empty() => {}
            _ => {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::PREDICATE_INCOMPATIBLE,
                    &val_ptr,
                    "Operator `contains` requires a non-empty string `value`",
                    "Set `value` to a non-empty substring to match.",
                ));
            }
        },
    }

    // Check compatibility between terminal read steps (`.exists()`, `.len()`) and op/value.
    if let Some(ref r) = read {
        match r.terminal_kind() {
            Some(ReadStep::Exists) => {
                if !matches!(op, PredicateOp::Eq | PredicateOp::Ne)
                    || !matches!(val, Some(PredicateValue::Scalar(Scalar::Bool(_))))
                {
                    diags.push(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::PREDICATE_INCOMPATIBLE,
                        path,
                        "Read path ending in `.exists()` produces a boolean and requires `op` in (`eq`, `ne`) with a boolean `value`",
                        "Use `\"op\": \"eq\", \"value\": true` (or drop `.exists()` and use `\"op\": \"exists\"`).",
                    ));
                }
            }
            Some(ReadStep::Len) => {
                let valid_op = matches!(
                    op,
                    PredicateOp::Eq
                        | PredicateOp::Ne
                        | PredicateOp::Gt
                        | PredicateOp::Gte
                        | PredicateOp::Lt
                        | PredicateOp::Lte
                );
                let valid_val = matches!(
                    &val,
                    Some(PredicateValue::Scalar(s)) if s.as_non_negative_int().is_some()
                );
                if !valid_op || !valid_val {
                    diags.push(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::PREDICATE_INCOMPATIBLE,
                        path,
                        "Read path ending in `.len()` produces a non-negative integer and requires a numeric comparison against a non-negative integer `value`",
                        "Compare `.len()` with `eq`/`ne`/`gt`/`gte`/`lt`/`lte` against an integer >= 0.",
                    ));
                }
            }
            _ => {}
        }
    }

    read.map(|r| LeafPredicate {
        read: r,
        op,
        value: val,
    })
}

fn validate_wake_gate_semantic(obj: &Map<String, Value>) -> Result<WakeGateDoc, Vec<Diagnostic>> {
    let mut diags = Vec::new();

    let id = obj["id"].as_str().unwrap().to_string();
    let version = obj["version"].as_i64().unwrap() as u32;
    let description = obj.get("description").and_then(Value::as_str).map(String::from);
    let comment = obj.get("comment").and_then(Value::as_str).map(String::from);
    let event_source = EventSource::from_str(obj["event_source"].as_str().unwrap()).unwrap();
    let quiet_window_s = obj["quiet_window_s"].as_i64().unwrap() as u32;

    let when_obj = obj["when"].as_object().unwrap();
    let primary = check_leaf_predicate(when_obj, "/when", &mut diags);
    let mut and_preds = Vec::new();
    if let Some(arr) = when_obj.get("and").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            let p = join_pointer("/when/and", &idx.to_string());
            if let Some(leaf) = check_leaf_predicate(item.as_object().unwrap(), &p, &mut diags) {
                and_preds.push(leaf);
            }
        }
    }

    let mut seen_aliases = HashSet::new();
    let mut extract = Vec::new();
    for (idx, item) in obj["extract"].as_array().unwrap().iter().enumerate() {
        let item_obj = item.as_object().unwrap();
        let p = join_pointer("/extract", &idx.to_string());
        let alias = item_obj["as"].as_str().unwrap().to_string();
        if !seen_aliases.insert(alias.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_EXTRACT_ALIAS,
                join_pointer(&p, "as"),
                format!("Duplicate extract alias `{alias}`"),
                "Give every entry in `extract` a distinct `as` name.",
            ));
        }
        let read_str = item_obj["read"].as_str().unwrap();
        match parse_read(read_str, &join_pointer(&p, "read")) {
            Ok(read) => {
                let default = item_obj
                    .get("default")
                    .map(|v| Scalar::from_json(v).expect("Stage 2 verified scalar"));
                extract.push(ExtractItem {
                    alias,
                    read,
                    default,
                });
            }
            Err(d) => diags.push(d),
        }
    }

    let emit_obj = obj["emit"].as_object().unwrap();
    let action = EmitAction::from_str(emit_obj["action"].as_str().unwrap()).unwrap();
    let severity = Severity::from_str(emit_obj["severity"].as_str().unwrap()).unwrap();
    let channel = emit_obj.get("channel").and_then(Value::as_str).map(String::from);
    let tags: Vec<String> = emit_obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();

    // Policy safety invariants.
    if action == EmitAction::Escalate && severity < Severity::Medium {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::EMIT_POLICY_INVARIANT,
            "/emit/severity",
            format!(
                "Action `escalate` cannot be paired with `{}` severity (must be medium, high, or critical)",
                severity.as_str()
            ),
            "Raise `emit.severity` to `medium`, `high`, or `critical`, or choose `log_only`/`wake_agent`.",
        ));
    }
    if action == EmitAction::Drop && severity > Severity::Low {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::EMIT_POLICY_INVARIANT,
            "/emit/action",
            format!(
                "Action `drop` cannot silently discard `{}` severity events",
                severity.as_str()
            ),
            "Lower `emit.severity` to `info`/`low`, or route high/critical events to `wake_agent`/`escalate`.",
        ));
    }
    if matches!(action, EmitAction::NotifyHuman | EmitAction::Escalate) && channel.is_none() {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::EMIT_POLICY_INVARIANT,
            "/emit/channel",
            format!("Action `{}` requires an explicit `emit.channel` target", action.as_str()),
            "Set `emit.channel` to a routing target such as `#ops` or `pager:oncall`.",
        ));
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(WakeGateDoc {
        id,
        version,
        description,
        comment,
        event_source,
        when: WhenClause {
            primary: primary.unwrap(),
            and: and_preds,
        },
        quiet_window_s,
        extract,
        emit: EmitSpec {
            action,
            severity,
            channel,
            tags,
        },
    })
}

fn check_non_blank(s: &str, path: &str, field_label: &str, diags: &mut Vec<Diagnostic>) {
    if s.trim().is_empty() {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::BLANK_TEXT_FIELD,
            path,
            format!("{field_label} must contain non-whitespace characters"),
            format!("Provide a concise, non-empty value for `{path}`."),
        ));
    }
}

fn is_safe_relative_path(p: &str) -> bool {
    if p.trim().is_empty() || p.starts_with('/') || p.starts_with('\\') || p.contains('\\') {
        return false;
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    // Windows drive letter prefix like C:...
    if p.len() >= 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':' {
        return false;
    }
    for segment in p.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn validate_handoff_semantic(obj: &Map<String, Value>) -> Result<HandoffDoc, Vec<Diagnostic>> {
    let mut diags = Vec::new();

    let id = obj["id"].as_str().unwrap().to_string();
    let version = obj["version"].as_i64().unwrap() as u32;
    let comment = obj.get("comment").and_then(Value::as_str).map(String::from);

    let t_obj = obj["task"].as_object().unwrap();
    let task = TaskSpec {
        id: t_obj["id"].as_str().unwrap().to_string(),
        title: t_obj["title"].as_str().unwrap().to_string(),
        from_agent: t_obj["from_agent"].as_str().unwrap().to_string(),
        to_agent: t_obj["to_agent"].as_str().unwrap().to_string(),
        next_action: t_obj["next_action"].as_str().unwrap().to_string(),
    };
    check_non_blank(&task.title, "/task/title", "Task title", &mut diags);
    check_non_blank(&task.from_agent, "/task/from_agent", "from_agent", &mut diags);
    check_non_blank(&task.to_agent, "/task/to_agent", "to_agent", &mut diags);
    check_non_blank(&task.next_action, "/task/next_action", "next_action", &mut diags);

    let status = HandoffStatus::from_str(obj["status"].as_str().unwrap()).unwrap();

    // Facts: unique keys + coherent supersedes graph.
    let mut facts = Vec::new();
    let mut fact_statuses: HashMap<String, FactStatus> = HashMap::new();
    for (idx, item) in obj["facts"].as_array().unwrap().iter().enumerate() {
        let f_obj = item.as_object().unwrap();
        let p = join_pointer("/facts", &idx.to_string());
        let key = f_obj["key"].as_str().unwrap().to_string();
        let value = Scalar::from_json(&f_obj["value"]).expect("Stage 2 verified scalar");
        let f_status = f_obj
            .get("status")
            .and_then(Value::as_str)
            .map(|s| FactStatus::from_str(s).unwrap())
            .unwrap_or(FactStatus::Active);
        let supersedes = f_obj
            .get("supersedes")
            .and_then(Value::as_str)
            .map(String::from);

        if fact_statuses.insert(key.clone(), f_status).is_some() {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_FACT_KEY,
                join_pointer(&p, "key"),
                format!("Duplicate fact key `{key}`"),
                "Give each fact a unique `key` (use distinct keys plus `status: \"superseded\"` and `supersedes` for revisions).",
            ));
        }
        facts.push(FactItem {
            key,
            value,
            status: f_status,
            supersedes,
        });
    }

    for (idx, fact) in facts.iter().enumerate() {
        if let Some(ref target) = fact.supersedes {
            let p = join_pointer("/facts", &idx.to_string());
            if target == &fact.key {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::INVALID_FACT_SUPERSEDES,
                    join_pointer(&p, "supersedes"),
                    format!("Fact `{}` cannot supersede itself", fact.key),
                    "Reference the key of a different superseded fact.",
                ));
            } else if let Some(&target_status) = fact_statuses.get(target) {
                if target_status != FactStatus::Superseded {
                    diags.push(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::ACTIVE_SUPERSEDED_CONTRADICTION,
                        join_pointer(&p, "supersedes"),
                        format!(
                            "Fact `{}` supersedes `{}`, but `{}` has status `{}` instead of `superseded`",
                            fact.key,
                            target,
                            target,
                            target_status.as_str()
                        ),
                        format!("Set `status: \"superseded\"` on fact `{target}` to eliminate ambiguity."),
                    ));
                }
            } else {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::INVALID_FACT_SUPERSEDES,
                    join_pointer(&p, "supersedes"),
                    format!("Fact `{}` supersedes unknown fact key `{target}` not present in `facts`", fact.key),
                    format!("Include the superseded fact `{target}` with `status: \"superseded\"` or remove `supersedes`."),
                ));
            }
        }
    }

    // Decisions: unique ids, non-blank summaries.
    let mut decisions = Vec::new();
    let mut seen_decisions = HashSet::new();
    for (idx, item) in obj["decisions"].as_array().unwrap().iter().enumerate() {
        let d_obj = item.as_object().unwrap();
        let p = join_pointer("/decisions", &idx.to_string());
        let did = d_obj["id"].as_str().unwrap().to_string();
        let summary = d_obj["summary"].as_str().unwrap().to_string();
        let d_status = DecisionStatus::from_str(d_obj["status"].as_str().unwrap()).unwrap();
        let rationale = d_obj.get("rationale").and_then(Value::as_str).map(String::from);

        check_non_blank(&summary, &join_pointer(&p, "summary"), "Decision summary", &mut diags);
        if !seen_decisions.insert(did.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_DECISION_ID,
                join_pointer(&p, "id"),
                format!("Duplicate decision id `{did}`"),
                "Assign a unique `id` to each decision.",
            ));
        }
        decisions.push(DecisionItem {
            id: did,
            summary,
            status: d_status,
            rationale,
        });
    }

    // Blockers: unique ids, non-blank summaries, coherent with top-level status.
    let mut blockers = Vec::new();
    let mut seen_blockers = HashSet::new();
    for (idx, item) in obj["blockers"].as_array().unwrap().iter().enumerate() {
        let b_obj = item.as_object().unwrap();
        let p = join_pointer("/blockers", &idx.to_string());
        let bid = b_obj["id"].as_str().unwrap().to_string();
        let summary = b_obj["summary"].as_str().unwrap().to_string();
        let severity = Severity::from_str(b_obj["severity"].as_str().unwrap()).unwrap();
        let owner = b_obj.get("owner").and_then(Value::as_str).map(String::from);
        let resolved = b_obj.get("resolved").and_then(Value::as_bool).unwrap_or(false);

        check_non_blank(&summary, &join_pointer(&p, "summary"), "Blocker summary", &mut diags);
        if !seen_blockers.insert(bid.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_BLOCKER_ID,
                join_pointer(&p, "id"),
                format!("Duplicate blocker id `{bid}`"),
                "Assign a unique `id` to each blocker.",
            ));
        }
        blockers.push(BlockerItem {
            id: bid,
            summary,
            severity,
            owner,
            resolved,
        });
    }

    let unresolved_count = blockers.iter().filter(|b| !b.resolved).count();
    if status == HandoffStatus::Blocked && unresolved_count == 0 {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::BLOCKED_WITHOUT_UNRESOLVED_BLOCKER,
            "/status",
            "Status is `blocked`, but there are no unresolved entries in `blockers`",
            "Add at least one unresolved blocker (`resolved: false`) or change `status` to `in_progress`/`ready_for_review`.",
        ));
    }
    if status == HandoffStatus::Done && unresolved_count > 0 {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::DONE_WITH_UNRESOLVED_BLOCKER,
            "/status",
            format!("Status is `done`, but {unresolved_count} blocker(s) remain unresolved"),
            "Mark blockers `resolved: true` or change `status` to `blocked`/`in_progress`.",
        ));
    }

    // Files: safe relative path, unique path.
    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    for (idx, item) in obj["files"].as_array().unwrap().iter().enumerate() {
        let f_obj = item.as_object().unwrap();
        let p = join_pointer("/files", &idx.to_string());
        let path = f_obj["path"].as_str().unwrap().to_string();
        let action = FileAction::from_str(f_obj["action"].as_str().unwrap()).unwrap();
        let digest = f_obj.get("digest").and_then(Value::as_str).map(String::from);

        if !is_safe_relative_path(&path) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::UNSAFE_FILE_PATH,
                join_pointer(&p, "path"),
                format!("File path `{path}` must be a clean relative path without leading `/`, `\\`, `.`, or `..`"),
                "Use a repository-relative forward-slash path such as `crates/sig-dsl-core/src/lib.rs`.",
            ));
        }
        if !seen_files.insert(path.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_FILE_PATH,
                join_pointer(&p, "path"),
                format!("Duplicate file path `{path}`"),
                "Keep a single entry per repository file path.",
            ));
        }
        files.push(FileItem {
            path,
            action,
            digest,
        });
    }

    // Checks: unique names, coherent with `done` status.
    let mut checks = Vec::new();
    let mut seen_checks = HashSet::new();
    for (idx, item) in obj["checks"].as_array().unwrap().iter().enumerate() {
        let c_obj = item.as_object().unwrap();
        let p = join_pointer("/checks", &idx.to_string());
        let name = c_obj["name"].as_str().unwrap().to_string();
        let outcome = CheckOutcomeKind::from_str(c_obj["outcome"].as_str().unwrap()).unwrap();
        let detail = c_obj.get("detail").and_then(Value::as_str).map(String::from);

        check_non_blank(&name, &join_pointer(&p, "name"), "Check name", &mut diags);
        if !seen_checks.insert(name.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_CHECK_NAME,
                join_pointer(&p, "name"),
                format!("Duplicate check name `{name}`"),
                "Give each verification check a unique `name`.",
            ));
        }
        checks.push(CheckItem {
            name,
            outcome,
            detail,
        });
    }

    if status == HandoffStatus::Done
        && checks.iter().any(|c| c.outcome == CheckOutcomeKind::Fail)
    {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::DONE_WITH_FAILED_CHECK,
            "/status",
            "Status is `done`, but one or more checks have outcome `fail`",
            "Resolve failing checks or set `status` to `in_progress`/`failed`.",
        ));
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(HandoffDoc {
        id,
        version,
        comment,
        task,
        status,
        facts,
        decisions,
        blockers,
        files,
        checks,
    })
}
