use crate::model::{
    Document, FactStatus, HandoffDoc, LeafPredicate, PredicateOp, PredicateValue, Scalar,
    WakeGateDoc,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Canonical identity format tag (mirrors Struct's `sil-normalized/1`).
pub const NORMALIZED_FORMAT_TAG: &str = "dsl-normalized/1";

/// Return a canonically normalised copy of a validated document:
/// - Strips non-semantic display/comment metadata (`description`, `comment`)
/// - Normalises pure sets (`emit.tags`, `in` predicate scalar lists)
/// - Deterministically sorts keyed collections (`extract`, `facts`, `decisions`, `blockers`, `files`, `checks`, `when.and`)
pub fn normalize_document(doc: &Document) -> Document {
    match doc {
        Document::WakeGate(w) => Document::WakeGate(normalize_wake_gate(w)),
        Document::Handoff(h) => Document::Handoff(normalize_handoff(h)),
    }
}

fn normalize_leaf(pred: &LeafPredicate) -> LeafPredicate {
    let value = pred.value.as_ref().map(|v| match v {
        PredicateValue::Scalar(s) => PredicateValue::Scalar(s.clone()),
        PredicateValue::List(items) => {
            let mut sorted = items.clone();
            if pred.op == PredicateOp::In {
                sorted.sort();
                sorted.dedup();
            }
            PredicateValue::List(sorted)
        }
    });
    LeafPredicate {
        read: pred.read.clone(),
        op: pred.op,
        value,
    }
}

fn leaf_sort_key(p: &LeafPredicate) -> (String, u8, String) {
    let val_str = p
        .value
        .as_ref()
        .map(|v| v.to_json().to_string())
        .unwrap_or_default();
    (p.read.to_string(), p.op.wire_code(), val_str)
}

fn normalize_wake_gate(w: &WakeGateDoc) -> WakeGateDoc {
    let primary = normalize_leaf(&w.when.primary);
    let mut and: Vec<LeafPredicate> = w.when.and.iter().map(normalize_leaf).collect();
    and.sort_by_key(leaf_sort_key);

    let mut extract = w.extract.clone();
    extract.sort_by(|a, b| a.alias.cmp(&b.alias));

    let mut tags = w.emit.tags.clone();
    tags.sort();
    tags.dedup();

    WakeGateDoc {
        id: w.id.clone(),
        version: w.version,
        description: None,
        comment: None,
        event_source: w.event_source,
        when: crate::model::WhenClause { primary, and },
        quiet_window_s: w.quiet_window_s,
        extract,
        emit: crate::model::EmitSpec {
            action: w.emit.action,
            severity: w.emit.severity,
            channel: w.emit.channel.clone(),
            tags,
        },
    }
}

fn normalize_handoff(h: &HandoffDoc) -> HandoffDoc {
    let mut facts = h.facts.clone();
    facts.sort_by(|a, b| a.key.cmp(&b.key));

    let mut decisions = h.decisions.clone();
    decisions.sort_by(|a, b| a.id.cmp(&b.id));

    let mut blockers = h.blockers.clone();
    blockers.sort_by(|a, b| a.id.cmp(&b.id));

    let mut files = h.files.clone();
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let mut checks = h.checks.clone();
    checks.sort_by(|a, b| a.name.cmp(&b.name));

    HandoffDoc {
        id: h.id.clone(),
        version: h.version,
        comment: None,
        task: h.task.clone(),
        status: h.status,
        facts,
        decisions,
        blockers,
        files,
        checks,
    }
}

/// Convert a document into its canonical JSON `Value` (sorted keys, stripped metadata & explicit defaults).
pub fn to_canonical_json(doc: &Document) -> Value {
    let norm = normalize_document(doc);
    match norm {
        Document::WakeGate(w) => wake_gate_to_json(&w),
        Document::Handoff(h) => handoff_to_json(&h),
    }
}

fn leaf_to_json(p: &LeafPredicate) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op".into(), Value::String(p.op.as_str().into()));
    m.insert("read".into(), Value::String(p.read.to_string()));
    if let Some(ref v) = p.value {
        m.insert("value".into(), v.to_json());
    }
    m
}

fn wake_gate_to_json(w: &WakeGateDoc) -> Value {
    let mut root = Map::new();
    let mut emit = Map::new();
    emit.insert("action".into(), Value::String(w.emit.action.as_str().into()));
    if let Some(ref ch) = w.emit.channel {
        emit.insert("channel".into(), Value::String(ch.clone()));
    }
    emit.insert(
        "severity".into(),
        Value::String(w.emit.severity.as_str().into()),
    );
    if !w.emit.tags.is_empty() {
        emit.insert(
            "tags".into(),
            Value::Array(w.emit.tags.iter().cloned().map(Value::String).collect()),
        );
    }
    root.insert("emit".into(), Value::Object(emit));

    root.insert(
        "event_source".into(),
        Value::String(w.event_source.as_str().into()),
    );

    let extract: Vec<Value> = w
        .extract
        .iter()
        .map(|e| {
            let mut m = Map::new();
            m.insert("as".into(), Value::String(e.alias.clone()));
            if let Some(ref def) = e.default {
                m.insert("default".into(), def.to_json());
            }
            m.insert("read".into(), Value::String(e.read.to_string()));
            Value::Object(m)
        })
        .collect();
    root.insert("extract".into(), Value::Array(extract));
    root.insert("id".into(), Value::String(w.id.clone()));
    root.insert("quiet_window_s".into(), Value::from(w.quiet_window_s));
    root.insert("schema".into(), Value::String("wake-gate/v1".into()));
    root.insert("version".into(), Value::from(w.version));

    let mut when = leaf_to_json(&w.when.primary);
    if !w.when.and.is_empty() {
        when.insert(
            "and".into(),
            Value::Array(w.when.and.iter().map(|p| Value::Object(leaf_to_json(p))).collect()),
        );
    }
    root.insert("when".into(), Value::Object(when));
    Value::Object(root)
}

fn handoff_to_json(h: &HandoffDoc) -> Value {
    let mut root = Map::new();

    let blockers: Vec<Value> = h
        .blockers
        .iter()
        .map(|b| {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(b.id.clone()));
            if let Some(ref owner) = b.owner {
                m.insert("owner".into(), Value::String(owner.clone()));
            }
            // Strip explicit default `resolved: false` for canonical equivalence.
            if b.resolved {
                m.insert("resolved".into(), Value::Bool(true));
            }
            m.insert("severity".into(), Value::String(b.severity.as_str().into()));
            m.insert("summary".into(), Value::String(b.summary.clone()));
            Value::Object(m)
        })
        .collect();
    root.insert("blockers".into(), Value::Array(blockers));

    let checks: Vec<Value> = h
        .checks
        .iter()
        .map(|c| {
            let mut m = Map::new();
            if let Some(ref detail) = c.detail {
                m.insert("detail".into(), Value::String(detail.clone()));
            }
            m.insert("name".into(), Value::String(c.name.clone()));
            m.insert("outcome".into(), Value::String(c.outcome.as_str().into()));
            Value::Object(m)
        })
        .collect();
    root.insert("checks".into(), Value::Array(checks));

    let decisions: Vec<Value> = h
        .decisions
        .iter()
        .map(|d| {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(d.id.clone()));
            if let Some(ref rat) = d.rationale {
                m.insert("rationale".into(), Value::String(rat.clone()));
            }
            m.insert("status".into(), Value::String(d.status.as_str().into()));
            m.insert("summary".into(), Value::String(d.summary.clone()));
            Value::Object(m)
        })
        .collect();
    root.insert("decisions".into(), Value::Array(decisions));

    let facts: Vec<Value> = h
        .facts
        .iter()
        .map(|f| {
            let mut m = Map::new();
            m.insert("key".into(), Value::String(f.key.clone()));
            // Strip explicit default `status: "active"` for canonical equivalence.
            if f.status != FactStatus::Active {
                m.insert("status".into(), Value::String(f.status.as_str().into()));
            }
            if let Some(ref sup) = f.supersedes {
                m.insert("supersedes".into(), Value::String(sup.clone()));
            }
            m.insert("value".into(), f.value.to_json());
            Value::Object(m)
        })
        .collect();
    root.insert("facts".into(), Value::Array(facts));

    let files: Vec<Value> = h
        .files
        .iter()
        .map(|f| {
            let mut m = Map::new();
            m.insert("action".into(), Value::String(f.action.as_str().into()));
            if let Some(ref dig) = f.digest {
                m.insert("digest".into(), Value::String(dig.clone()));
            }
            m.insert("path".into(), Value::String(f.path.clone()));
            Value::Object(m)
        })
        .collect();
    root.insert("files".into(), Value::Array(files));

    root.insert("id".into(), Value::String(h.id.clone()));
    root.insert("schema".into(), Value::String("handoff/v1".into()));
    root.insert("status".into(), Value::String(h.status.as_str().into()));

    let mut task = Map::new();
    task.insert("from_agent".into(), Value::String(h.task.from_agent.clone()));
    task.insert("id".into(), Value::String(h.task.id.clone()));
    task.insert("next_action".into(), Value::String(h.task.next_action.clone()));
    task.insert("title".into(), Value::String(h.task.title.clone()));
    task.insert("to_agent".into(), Value::String(h.task.to_agent.clone()));
    root.insert("task".into(), Value::Object(task));

    root.insert("version".into(), Value::from(h.version));
    Value::Object(root)
}

/// Produce the typed, length-framed `dsl-normalized/1` canonical byte sequence for hashing.
///
/// Numeric types (`1` vs `1.0`, `0.0` vs `-0.0`) remain distinct via explicit type tags
/// and raw IEEE-754 bit encoding, matching Struct's `sil-normalized/1` contract.
pub fn canonical_identity_bytes(doc: &Document) -> Vec<u8> {
    let norm = normalize_document(doc);
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(NORMALIZED_FORMAT_TAG.as_bytes());
    out.push(0x00);
    write_str(&mut out, norm.schema_id());

    match &norm {
        Document::WakeGate(w) => {
            out.push(0x10);
            write_str(&mut out, &w.id);
            write_u32(&mut out, w.version);
            out.push(w.event_source.wire_code());
            write_u32(&mut out, w.quiet_window_s);
            write_leaf(&mut out, &w.when.primary);
            write_u32(&mut out, w.when.and.len() as u32);
            for p in &w.when.and {
                write_leaf(&mut out, p);
            }
            write_u32(&mut out, w.extract.len() as u32);
            for e in &w.extract {
                write_str(&mut out, &e.alias);
                write_str(&mut out, &e.read.to_string());
                match &e.default {
                    None => out.push(0x00),
                    Some(s) => {
                        out.push(0x01);
                        write_scalar(&mut out, s);
                    }
                }
            }
            out.push(w.emit.action.wire_code());
            out.push(w.emit.severity.wire_code());
            write_opt_str(&mut out, w.emit.channel.as_deref());
            write_u32(&mut out, w.emit.tags.len() as u32);
            for t in &w.emit.tags {
                write_str(&mut out, t);
            }
        }
        Document::Handoff(h) => {
            out.push(0x20);
            write_str(&mut out, &h.id);
            write_u32(&mut out, h.version);
            out.push(h.status.wire_code());
            write_str(&mut out, &h.task.id);
            write_str(&mut out, &h.task.title);
            write_str(&mut out, &h.task.from_agent);
            write_str(&mut out, &h.task.to_agent);
            write_str(&mut out, &h.task.next_action);

            write_u32(&mut out, h.facts.len() as u32);
            for f in &h.facts {
                write_str(&mut out, &f.key);
                write_scalar(&mut out, &f.value);
                out.push(f.status.wire_code());
                write_opt_str(&mut out, f.supersedes.as_deref());
            }

            write_u32(&mut out, h.decisions.len() as u32);
            for d in &h.decisions {
                write_str(&mut out, &d.id);
                out.push(d.status.wire_code());
                write_str(&mut out, &d.summary);
                write_opt_str(&mut out, d.rationale.as_deref());
            }

            write_u32(&mut out, h.blockers.len() as u32);
            for b in &h.blockers {
                write_str(&mut out, &b.id);
                out.push(b.severity.wire_code());
                out.push(u8::from(b.resolved));
                write_str(&mut out, &b.summary);
                write_opt_str(&mut out, b.owner.as_deref());
            }

            write_u32(&mut out, h.files.len() as u32);
            for f in &h.files {
                write_str(&mut out, &f.path);
                out.push(f.action.wire_code());
                write_opt_str(&mut out, f.digest.as_deref());
            }

            write_u32(&mut out, h.checks.len() as u32);
            for c in &h.checks {
                write_str(&mut out, &c.name);
                out.push(c.outcome.wire_code());
                write_opt_str(&mut out, c.detail.as_deref());
            }
        }
    }

    out
}

/// Compute lowercase SHA-256 hex digest of the `dsl-normalized/1` canonical identity bytes.
pub fn content_digest(doc: &Document) -> String {
    let bytes = canonical_identity_bytes(doc);
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.push(0x04);
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => out.push(0x00),
        Some(v) => {
            out.push(0x01);
            write_str(out, v);
        }
    }
}

fn write_scalar(out: &mut Vec<u8>, s: &Scalar) {
    match s {
        Scalar::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        Scalar::Int(i) => {
            out.push(0x02);
            out.extend_from_slice(&i.to_be_bytes());
        }
        Scalar::Float(f) => {
            out.push(0x03);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Scalar::Str(v) => write_str(out, v),
    }
}

fn write_leaf(out: &mut Vec<u8>, p: &LeafPredicate) {
    write_str(out, &p.read.to_string());
    out.push(p.op.wire_code());
    match &p.value {
        None => out.push(0x00),
        Some(PredicateValue::Scalar(s)) => {
            out.push(0x01);
            write_scalar(out, s);
        }
        Some(PredicateValue::List(items)) => {
            out.push(0x02);
            write_u32(out, items.len() as u32);
            for item in items {
                write_scalar(out, item);
            }
        }
    }
}
