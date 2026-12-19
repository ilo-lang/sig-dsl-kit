use crate::error::{join_pointer, semantic_codes, Diagnostic, Stage};
use crate::model::{
    ActiveFactItem, BlockerItem, CheckItem, CheckOutcomeKind, ClaimDisposition, DecisionItem,
    DecisionStatus, Document, EmitAction, EmitSpec, EventSource, ExtractItem, FactItem, FactStatus,
    FileAction, FileCheckStatus, FileItem, HandoffDoc, HandoffStatus, LeafPredicate, OnViolation,
    PeerBlockerItem, PeerDecisionItem, PeerDecisionStatus, PeerHandoffDoc, PeerHandoffStatus,
    PredicateOp, PredicateValue, Scalar, SchemaKind, Severity, SupersededClaimItem, TaskSpec,
    ToolPolicyDoc, VerifiedFileItem, WakeGateDoc, WhenClause,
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
        SchemaKind::PeerHandoffV1 => validate_peer_handoff_semantic(obj).map(Document::PeerHandoff),
        SchemaKind::ToolPolicyV1 => validate_tool_policy_semantic(obj).map(Document::ToolPolicy),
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

fn validate_peer_handoff_semantic(
    obj: &Map<String, Value>,
) -> Result<PeerHandoffDoc, Vec<Diagnostic>> {
    let mut diags = Vec::new();

    let id = obj["id"].as_str().unwrap().to_string();
    let comment = obj.get("comment").and_then(Value::as_str).map(String::from);
    let from_session = obj["from_session"].as_str().unwrap().to_string();
    let to_session = obj["to_session"].as_str().unwrap().to_string();
    let status = PeerHandoffStatus::from_str(obj["status"].as_str().unwrap()).unwrap();

    check_non_blank(&from_session, "/from_session", "from_session", &mut diags);
    check_non_blank(&to_session, "/to_session", "to_session", &mut diags);
    if status == PeerHandoffStatus::Handoff && from_session == to_session {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::INVALID_PEER_HANDOFF_STATE,
            "/to_session",
            format!("Handoff `from_session` and `to_session` cannot both be `{from_session}` when status is `handoff`"),
            "Set `to_session` to a distinct receiving session or change `status` to `in_progress`.",
        ));
    }

    // Active facts: unique keys, non-blank source.
    let mut active_facts = Vec::new();
    let mut active_keys: HashSet<String> = HashSet::new();
    for (idx, item) in obj["active_facts"].as_array().unwrap().iter().enumerate() {
        let f_obj = item.as_object().unwrap();
        let p = join_pointer("/active_facts", &idx.to_string());
        let key = f_obj["key"].as_str().unwrap().to_string();
        let value = Scalar::from_json(&f_obj["value"]).expect("Stage 2 verified scalar");
        let source = f_obj["source"].as_str().unwrap().to_string();

        check_non_blank(&source, &join_pointer(&p, "source"), "Fact source", &mut diags);
        if !active_keys.insert(key.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_FACT_KEY,
                join_pointer(&p, "key"),
                format!("Duplicate active fact key `{key}`"),
                "Keep a single authoritative entry per key in `active_facts`.",
            ));
        }
        active_facts.push(ActiveFactItem { key, value, source });
    }

    // Superseded / refuted claims: unique keys, disjoint from active_facts, valid replaced_by.
    let mut superseded_claims = Vec::new();
    let mut seen_superseded: HashSet<String> = HashSet::new();
    for (idx, item) in obj["superseded_claims"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let c_obj = item.as_object().unwrap();
        let p = join_pointer("/superseded_claims", &idx.to_string());
        let key = c_obj["key"].as_str().unwrap().to_string();
        let value = Scalar::from_json(&c_obj["value"]).expect("Stage 2 verified scalar");
        let disposition =
            ClaimDisposition::from_str(c_obj["disposition"].as_str().unwrap()).unwrap();
        let reason = c_obj["reason"].as_str().unwrap().to_string();
        let replaced_by = c_obj
            .get("replaced_by")
            .and_then(Value::as_str)
            .map(String::from);

        check_non_blank(&reason, &join_pointer(&p, "reason"), "Claim reason", &mut diags);
        if !seen_superseded.insert(key.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_FACT_KEY,
                join_pointer(&p, "key"),
                format!("Duplicate superseded/refuted claim key `{key}`"),
                "Assign each superseded or refuted claim a unique key.",
            ));
        }
        if active_keys.contains(&key) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::ACTIVE_SUPERSEDED_CONTRADICTION,
                join_pointer(&p, "key"),
                format!(
                    "Contradictory fact key `{key}` appears in both `active_facts` and `superseded_claims` ({})",
                    disposition.as_str()
                ),
                "Give superseded/refuted claims a distinct historical key (e.g. `port_old` replaced_by `port_active`) or remove the conflicting entry.",
            ));
        }
        if let Some(ref rep) = replaced_by {
            let rp = join_pointer(&p, "replaced_by");
            if rep == &key {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::INVALID_FACT_SUPERSEDES,
                    rp,
                    format!("Superseded claim `{key}` cannot be replaced by itself"),
                    "Point `replaced_by` to a distinct authoritative key in `active_facts`.",
                ));
            } else if !active_keys.contains(rep) {
                diags.push(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::INVALID_FACT_SUPERSEDES,
                    rp,
                    format!(
                        "Superseded claim `{key}` references `replaced_by: \"{rep}\"`, which is not in `active_facts`"
                    ),
                    format!("Add `{rep}` to `active_facts` or remove `replaced_by`."),
                ));
            }
        }
        superseded_claims.push(SupersededClaimItem {
            key,
            value,
            disposition,
            reason,
            replaced_by,
        });
    }

    // Decisions: unique ids, non-blank summary & rationale.
    let mut decisions = Vec::new();
    let mut seen_decisions = HashSet::new();
    for (idx, item) in obj["decisions"].as_array().unwrap().iter().enumerate() {
        let d_obj = item.as_object().unwrap();
        let p = join_pointer("/decisions", &idx.to_string());
        let did = d_obj["id"].as_str().unwrap().to_string();
        let summary = d_obj["summary"].as_str().unwrap().to_string();
        let d_status = PeerDecisionStatus::from_str(d_obj["status"].as_str().unwrap()).unwrap();
        let rationale = d_obj["rationale"].as_str().unwrap().to_string();

        check_non_blank(
            &summary,
            &join_pointer(&p, "summary"),
            "Decision summary",
            &mut diags,
        );
        check_non_blank(
            &rationale,
            &join_pointer(&p, "rationale"),
            "Decision rationale",
            &mut diags,
        );
        if !seen_decisions.insert(did.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_DECISION_ID,
                join_pointer(&p, "id"),
                format!("Duplicate decision id `{did}`"),
                "Assign a unique `id` to each decision.",
            ));
        }
        decisions.push(PeerDecisionItem {
            id: did,
            summary,
            status: d_status,
            rationale,
        });
    }

    // Blockers: unique ids, non-blank summary/owner, coherent with status.
    let mut open_blockers = Vec::new();
    let mut seen_blockers = HashSet::new();
    for (idx, item) in obj["open_blockers"].as_array().unwrap().iter().enumerate() {
        let b_obj = item.as_object().unwrap();
        let p = join_pointer("/open_blockers", &idx.to_string());
        let bid = b_obj["id"].as_str().unwrap().to_string();
        let summary = b_obj["summary"].as_str().unwrap().to_string();
        let resolved = b_obj["resolved"].as_bool().unwrap();
        let owner = b_obj.get("owner").and_then(Value::as_str).map(String::from);

        check_non_blank(
            &summary,
            &join_pointer(&p, "summary"),
            "Blocker summary",
            &mut diags,
        );
        if let Some(ref own) = owner {
            check_non_blank(own, &join_pointer(&p, "owner"), "Blocker owner", &mut diags);
        }
        if !seen_blockers.insert(bid.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_BLOCKER_ID,
                join_pointer(&p, "id"),
                format!("Duplicate blocker id `{bid}`"),
                "Assign a unique `id` to each blocker.",
            ));
        }
        open_blockers.push(PeerBlockerItem {
            id: bid,
            summary,
            resolved,
            owner,
        });
    }

    let unresolved_count = open_blockers.iter().filter(|b| !b.resolved).count();
    if status == PeerHandoffStatus::Blocked && unresolved_count == 0 {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::BLOCKED_WITHOUT_UNRESOLVED_BLOCKER,
            "/status",
            "Status is `blocked`, but `open_blockers` contains no unresolved (`resolved: false`) entries",
            "Add at least one blocker with `resolved: false` or change `status` to `in_progress`/`handoff`.",
        ));
    }
    if status == PeerHandoffStatus::Done && unresolved_count > 0 {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::DONE_WITH_UNRESOLVED_BLOCKER,
            "/status",
            format!("Status is `done`, but {unresolved_count} blocker(s) remain unresolved"),
            "Mark blockers `resolved: true` or change `status` to `blocked`/`in_progress`.",
        ));
    }

    // Verified files: clean relative path, unique path, must carry sha256_prefix and/or check_status.
    let mut verified_files = Vec::new();
    let mut seen_files = HashSet::new();
    for (idx, item) in obj["verified_files"].as_array().unwrap().iter().enumerate() {
        let f_obj = item.as_object().unwrap();
        let p = join_pointer("/verified_files", &idx.to_string());
        let path = f_obj["path"].as_str().unwrap().to_string();
        let sha256_prefix = f_obj
            .get("sha256_prefix")
            .and_then(Value::as_str)
            .map(String::from);
        let check_status = f_obj
            .get("check_status")
            .and_then(Value::as_str)
            .map(|s| FileCheckStatus::from_str(s).unwrap());

        if !is_safe_relative_path(&path) || path.starts_with('~') {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::UNSAFE_FILE_PATH,
                join_pointer(&p, "path"),
                format!("File path `{path}` must be a clean relative path without leading `/`, `~`, `\\`, `.`, or `..`"),
                "Use a repository-relative forward-slash path such as `crates/sig-dsl-core/src/lib.rs`.",
            ));
        }
        if !seen_files.insert(path.clone()) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::DUPLICATE_FILE_PATH,
                join_pointer(&p, "path"),
                format!("Duplicate verified file path `{path}`"),
                "Keep a single entry per repository file path in `verified_files`.",
            ));
        }
        if sha256_prefix.is_none() && check_status.is_none() {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::MISSING_FILE_VERIFICATION,
                &p,
                format!("Verified file `{path}` must specify `sha256_prefix`, `check_status`, or both"),
                "Add a lowercase hex `sha256_prefix` (8..64 chars) and/or `check_status` (`pass`|`fail`|`pending`|`verified`).",
            ));
        }
        verified_files.push(VerifiedFileItem {
            path,
            sha256_prefix,
            check_status,
        });
    }

    if status == PeerHandoffStatus::Done
        && verified_files
            .iter()
            .any(|f| f.check_status == Some(FileCheckStatus::Fail))
    {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::DONE_WITH_FAILED_CHECK,
            "/status",
            "Status is `done`, but one or more `verified_files` entries have `check_status: \"fail\"`",
            "Fix failing file checks or change `status` to `in_progress`/`blocked`.",
        ));
    }

    // Next actions: non-blank strings; required >= 1 unless status == done.
    let mut next_actions = Vec::new();
    for (idx, item) in obj["next_actions"].as_array().unwrap().iter().enumerate() {
        let act = item.as_str().unwrap().to_string();
        check_non_blank(
            &act,
            &join_pointer("/next_actions", &idx.to_string()),
            "Next action",
            &mut diags,
        );
        next_actions.push(act);
    }
    if status != PeerHandoffStatus::Done && next_actions.is_empty() {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::INVALID_PEER_HANDOFF_STATE,
            "/next_actions",
            format!("Status `{}` requires at least one entry in `next_actions`", status.as_str()),
            "Add at least one concrete next step for the receiving session, or set `status` to `done`.",
        ));
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(PeerHandoffDoc {
        id,
        comment,
        from_session,
        to_session,
        status,
        active_facts,
        superseded_claims,
        decisions,
        open_blockers,
        verified_files,
        next_actions,
    })
}

fn validate_allow_host(entry: &str, path: &str, diags: &mut Vec<Diagnostic>) {
    if entry.trim() != entry || entry.is_empty() || entry.bytes().any(|b| b.is_ascii_whitespace()) {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Host allowlist entry `{entry}` must not be blank or contain whitespace"),
            "Provide an exact lowercase hostname or `host:port` (e.g. `spark1.tail1af4ee.ts.net:8888`).",
        ));
        return;
    }
    if entry.contains('*') || entry.contains('?') {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Wildcard host pattern `{entry}` is forbidden in `allow_hosts`"),
            "Enumerate exact allowlisted hostnames instead of wildcard `*` or `?` patterns.",
        ));
        return;
    }
    if entry.contains("://") || entry.contains('/') || entry.contains('@') || entry.contains('\\') {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Host entry `{entry}` must be a bare hostname or `host:port` without schemes, paths, or credentials"),
            "Strip URL schemes (`https://`), credentials, and path suffixes from `allow_hosts`.",
        ));
        return;
    }

    let (host, port_opt) = match entry.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (entry, None),
    };

    if host.is_empty() || host.contains(':') {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Malformed host specification `{entry}` in `allow_hosts`"),
            "Use a lowercase DNS hostname or IPv4 address with optional `:port`.",
        ));
        return;
    }
    if matches!(host, "0.0.0.0" | "255.255.255.255") {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Unspecified or broadcast address `{host}` is forbidden in `allow_hosts`"),
            "Specify a concrete loopback or target hostname instead of `0.0.0.0`.",
        ));
        return;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Invalid hostname `{host}` in `allow_hosts`"),
            "Use dot-separated lowercase alphanumeric labels (no leading/trailing/double dots).",
        ));
        return;
    }
    let valid_labels = host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !valid_labels {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_HOST_POLICY,
            path,
            format!("Hostname `{host}` contains disallowed or uppercase characters"),
            "Use lowercase ASCII letters, digits, hyphens, and dots only (e.g. `api.github.com`).",
        ));
        return;
    }
    if let Some(port_s) = port_opt {
        let valid_port = !port_s.is_empty()
            && !(port_s.len() > 1 && port_s.starts_with('0'))
            && port_s.bytes().all(|b| b.is_ascii_digit())
            && port_s.parse::<u16>().map(|p| p >= 1).unwrap_or(false);
        if !valid_port {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::UNSAFE_HOST_POLICY,
                path,
                format!("Invalid port `{port_s}` in host entry `{entry}`"),
                "Specify a valid TCP port between 1 and 65535.",
            ));
        }
    }
}

fn is_safe_policy_path(p: &str) -> bool {
    is_safe_relative_path(p)
        && !p.starts_with('~')
        && !p.contains('*')
        && !p.contains('?')
}

fn validate_allow_command(entry: &str, path: &str, diags: &mut Vec<Diagnostic>) {
    if entry.trim() != entry || entry.is_empty() {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_COMMAND_POLICY,
            path,
            format!("Command allowlist entry `{entry}` must not be blank or padded with spaces"),
            "Provide an exact command name or `command subcommand` entry such as `cargo test`.",
        ));
        return;
    }
    if entry.contains('*') || entry.contains('?') {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_COMMAND_POLICY,
            path,
            format!("Wildcard command pattern `{entry}` is forbidden in `allow_commands`"),
            "Enumerate explicit commands (e.g. `cargo test`, `git status`) instead of wildcard `*` or `?`.",
        ));
        return;
    }
    if entry.contains('/') || entry.contains('\\') || entry.contains("..") {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_COMMAND_POLICY,
            path,
            format!("Command entry `{entry}` must not contain path separators or traversal (`/`/`\\`/`..`)"),
            "Allowlist bare command names resolved via safe PATH (e.g. `cargo test`), not `/bin/sh` or relative paths.",
        ));
        return;
    }
    let has_shell_meta = entry.bytes().any(|b| {
        b < 0x20
            || b == 0x7F
            || matches!(
                b,
                b';' | b'|'
                    | b'&'
                    | b'$'
                    | b'`'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'<'
                    | b'>'
                    | b'\''
                    | b'"'
                    | b'!'
                    | b'#'
                    | b'='
            )
    });
    if has_shell_meta || entry.contains("  ") {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_COMMAND_POLICY,
            path,
            format!("Command entry `{entry}` contains forbidden shell metacharacters or irregular spacing"),
            "Remove shell operators (`;`, `|`, `&`, `$`, quotes, redirects) and use 1..3 space-separated tokens.",
        ));
        return;
    }

    let tokens: Vec<&str> = entry.split(' ').collect();
    if tokens.is_empty() || tokens.len() > 3 {
        diags.push(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::UNSAFE_COMMAND_POLICY,
            path,
            format!("Command entry `{entry}` has {} tokens; allowed range is 1..=3", tokens.len()),
            "Limit each `allow_commands` entry to 1..3 tokens (e.g. `cargo test` or `git diff`).",
        ));
        return;
    }
    for tok in tokens {
        let bytes = tok.as_bytes();
        let valid_tok = !bytes.is_empty()
            && bytes.len() <= 32
            && bytes[0].is_ascii_alphanumeric()
            && bytes[1..].iter().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
            });
        if !valid_tok {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::UNSAFE_COMMAND_POLICY,
                path,
                format!("Invalid command token `{tok}` in `allow_commands` entry `{entry}`"),
                "Each token must start with an ASCII letter/digit (no `-flag` tokens or special characters).",
            ));
            return;
        }
    }
}

fn validate_tool_policy_semantic(
    obj: &Map<String, Value>,
) -> Result<ToolPolicyDoc, Vec<Diagnostic>> {
    let mut diags = Vec::new();

    let id = obj["id"].as_str().unwrap().to_string();
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .map(String::from);
    let comment = obj.get("comment").and_then(Value::as_str).map(String::from);
    let subject = obj["subject"].as_str().unwrap().to_string();
    let max_steps = obj["max_steps"].as_i64().unwrap() as u32;
    let max_tokens = obj["max_tokens"].as_i64().unwrap() as u32;
    let rate_per_min = obj["rate_per_min"].as_i64().unwrap() as u32;
    let on_violation = OnViolation::from_str(obj["on_violation"].as_str().unwrap()).unwrap();

    let mut allow_hosts = Vec::new();
    for (idx, item) in obj["allow_hosts"].as_array().unwrap().iter().enumerate() {
        let host = item.as_str().unwrap().to_string();
        validate_allow_host(&host, &join_pointer("/allow_hosts", &idx.to_string()), &mut diags);
        allow_hosts.push(host);
    }

    let mut allow_paths = Vec::new();
    for (idx, item) in obj["allow_paths"].as_array().unwrap().iter().enumerate() {
        let p = item.as_str().unwrap().to_string();
        if !is_safe_policy_path(&p) {
            diags.push(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::UNSAFE_FILE_PATH,
                join_pointer("/allow_paths", &idx.to_string()),
                format!(
                    "Allowlist path `{p}` must be a clean repository-relative prefix without leading `/`, `~`, `\\`, `.`, `..`, or wildcards `*`/`?`"
                ),
                "Use a clean relative path prefix such as `crates/sig-dsl-core` or `fixtures/valid`.",
            ));
        }
        allow_paths.push(p);
    }

    let mut allow_commands = Vec::new();
    for (idx, item) in obj["allow_commands"].as_array().unwrap().iter().enumerate() {
        let cmd = item.as_str().unwrap().to_string();
        validate_allow_command(
            &cmd,
            &join_pointer("/allow_commands", &idx.to_string()),
            &mut diags,
        );
        allow_commands.push(cmd);
    }

    let mut audit_filters = Vec::new();
    for (idx, item) in obj["audit_filters"].as_array().unwrap().iter().enumerate() {
        let p = join_pointer("/audit_filters", &idx.to_string());
        if let Some(leaf) = check_leaf_predicate(item.as_object().unwrap(), &p, &mut diags) {
            audit_filters.push(leaf);
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(ToolPolicyDoc {
        id,
        description,
        comment,
        subject,
        allow_hosts,
        allow_paths,
        allow_commands,
        max_steps,
        max_tokens,
        rate_per_min,
        audit_filters,
        on_violation,
    })
}
