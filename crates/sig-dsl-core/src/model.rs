#![allow(clippy::should_implement_trait)]

use crate::read::{eval_read, ReadPath};
use serde_json::{Number, Value};
use std::cmp::Ordering;

pub const SCHEMA_WAKE_GATE_V1: &str = "wake-gate/v1";
pub const SCHEMA_HANDOFF_V1: &str = "handoff/v1";
pub const SCHEMA_PEER_HANDOFF_V1: &str = "peer-handoff/v1";
pub const SCHEMA_TOOL_POLICY_V1: &str = "tool-policy/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemaKind {
    WakeGateV1,
    HandoffV1,
    PeerHandoffV1,
    ToolPolicyV1,
}

impl SchemaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SchemaKind::WakeGateV1 => SCHEMA_WAKE_GATE_V1,
            SchemaKind::HandoffV1 => SCHEMA_HANDOFF_V1,
            SchemaKind::PeerHandoffV1 => SCHEMA_PEER_HANDOFF_V1,
            SchemaKind::ToolPolicyV1 => SCHEMA_TOOL_POLICY_V1,
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            SCHEMA_WAKE_GATE_V1 => Some(SchemaKind::WakeGateV1),
            SCHEMA_HANDOFF_V1 => Some(SchemaKind::HandoffV1),
            SCHEMA_PEER_HANDOFF_V1 => Some(SchemaKind::PeerHandoffV1),
            SCHEMA_TOOL_POLICY_V1 => Some(SchemaKind::ToolPolicyV1),
            _ => None,
        }
    }

    pub fn schema_version(&self) -> u32 {
        match self {
            SchemaKind::WakeGateV1 => 1,
            SchemaKind::HandoffV1 => 1,
            SchemaKind::PeerHandoffV1 => 1,
            SchemaKind::ToolPolicyV1 => 1,
        }
    }
}

/// Typed JSON scalar preserving integer vs IEEE-754 float identity (including `-0.0` vs `0.0`).
#[derive(Debug, Clone)]
pub enum Scalar {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Scalar::Bool(a), Scalar::Bool(b)) => a == b,
            (Scalar::Int(a), Scalar::Int(b)) => a == b,
            (Scalar::Float(a), Scalar::Float(b)) => a.to_bits() == b.to_bits(),
            (Scalar::Str(a), Scalar::Str(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Scalar {}

impl PartialOrd for Scalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Scalar {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank = |s: &Scalar| -> u8 {
            match s {
                Scalar::Bool(_) => 0,
                Scalar::Int(_) => 1,
                Scalar::Float(_) => 2,
                Scalar::Str(_) => 3,
            }
        };
        rank(self).cmp(&rank(other)).then_with(|| match (self, other) {
            (Scalar::Bool(a), Scalar::Bool(b)) => a.cmp(b),
            (Scalar::Int(a), Scalar::Int(b)) => a.cmp(b),
            (Scalar::Float(a), Scalar::Float(b)) => a.to_bits().cmp(&b.to_bits()),
            (Scalar::Str(a), Scalar::Str(b)) => a.cmp(b),
            _ => Ordering::Equal,
        })
    }
}

impl Scalar {
    pub fn from_json(v: &Value) -> Option<Self> {
        match v {
            Value::Bool(b) => Some(Scalar::Bool(*b)),
            Value::String(s) => Some(Scalar::Str(s.clone())),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Some(Scalar::Int(i))
                } else {
                    n.as_f64().filter(|f| f.is_finite()).map(Scalar::Float)
                }
            }
            _ => None,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Scalar::Bool(b) => Value::Bool(*b),
            Scalar::Int(i) => Value::Number(Number::from(*i)),
            Scalar::Float(f) => Value::Number(Number::from_f64(*f).expect("finite float")),
            Scalar::Str(s) => Value::String(s.clone()),
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Scalar::Int(i) => Some(*i as f64),
            Scalar::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_non_negative_int(&self) -> Option<u64> {
        match self {
            Scalar::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn display_compact(&self) -> String {
        match self {
            Scalar::Bool(b) => b.to_string(),
            Scalar::Int(i) => i.to_string(),
            Scalar::Float(f) => {
                if f.to_bits() == (-0.0_f64).to_bits() {
                    "-0.0".to_string()
                } else {
                    let s = f.to_string();
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        s
                    } else {
                        format!("{s}.0")
                    }
                }
            }
            Scalar::Str(s) => serde_json::to_string(s).unwrap(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PredicateValue {
    Scalar(Scalar),
    List(Vec<Scalar>),
}

impl PredicateValue {
    pub fn to_json(&self) -> Value {
        match self {
            PredicateValue::Scalar(s) => s.to_json(),
            PredicateValue::List(items) => Value::Array(items.iter().map(Scalar::to_json).collect()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventSource {
    Sensor,
    Peer,
    Timer,
    Webhook,
    System,
}

impl EventSource {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "sensor" => Some(Self::Sensor),
            "peer" => Some(Self::Peer),
            "timer" => Some(Self::Timer),
            "webhook" => Some(Self::Webhook),
            "system" => Some(Self::System),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sensor => "sensor",
            Self::Peer => "peer",
            Self::Timer => "timer",
            Self::Webhook => "webhook",
            Self::System => "system",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Sensor => 0,
            Self::Peer => 1,
            Self::Timer => 2,
            Self::Webhook => 3,
            Self::System => 4,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Sensor),
            1 => Some(Self::Peer),
            2 => Some(Self::Timer),
            3 => Some(Self::Webhook),
            4 => Some(Self::System),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Sensor => "sn",
            Self::Peer => "pr",
            Self::Timer => "tm",
            Self::Webhook => "wh",
            Self::System => "sy",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "sn" | "sensor" => Some(Self::Sensor),
            "pr" | "peer" => Some(Self::Peer),
            "tm" | "timer" => Some(Self::Timer),
            "wh" | "webhook" => Some(Self::Webhook),
            "sy" | "system" => Some(Self::System),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PredicateOp {
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
    Exists,
    In,
    Contains,
}

impl PredicateOp {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "gt" => Some(Self::Gt),
            "gte" => Some(Self::Gte),
            "lt" => Some(Self::Lt),
            "lte" => Some(Self::Lte),
            "exists" => Some(Self::Exists),
            "in" => Some(Self::In),
            "contains" => Some(Self::Contains),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Exists => "exists",
            Self::In => "in",
            Self::Contains => "contains",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Eq => 0,
            Self::Ne => 1,
            Self::Gt => 2,
            Self::Gte => 3,
            Self::Lt => 4,
            Self::Lte => 5,
            Self::Exists => 6,
            Self::In => 7,
            Self::Contains => 8,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Eq),
            1 => Some(Self::Ne),
            2 => Some(Self::Gt),
            3 => Some(Self::Gte),
            4 => Some(Self::Lt),
            5 => Some(Self::Lte),
            6 => Some(Self::Exists),
            7 => Some(Self::In),
            8 => Some(Self::Contains),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Ne => "!=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
            Self::Exists => "ex",
            Self::In => "in",
            Self::Contains => "ct",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "=" | "eq" => Some(Self::Eq),
            "!=" | "ne" => Some(Self::Ne),
            ">" | "gt" => Some(Self::Gt),
            ">=" | "gte" => Some(Self::Gte),
            "<" | "lt" => Some(Self::Lt),
            "<=" | "lte" => Some(Self::Lte),
            "ex" | "exists" => Some(Self::Exists),
            "in" => Some(Self::In),
            "ct" | "contains" => Some(Self::Contains),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafPredicate {
    pub read: ReadPath,
    pub op: PredicateOp,
    pub value: Option<PredicateValue>,
}

impl LeafPredicate {
    /// Safe non-executable evaluation against a JSON context object.
    pub fn eval(&self, context: &Value) -> bool {
        let got = eval_read(&self.read, context);
        match self.op {
            PredicateOp::Exists => matches!(got, Some(v) if !v.is_null()),
            PredicateOp::Eq => match (got.and_then(|v| Scalar::from_json(&v)), &self.value) {
                (Some(a), Some(PredicateValue::Scalar(b))) => scalar_value_eq(&a, b),
                _ => false,
            },
            PredicateOp::Ne => match (got.and_then(|v| Scalar::from_json(&v)), &self.value) {
                (Some(a), Some(PredicateValue::Scalar(b))) => !scalar_value_eq(&a, b),
                _ => false,
            },
            PredicateOp::Gt => cmp_numeric(got, &self.value, |a, b| a > b),
            PredicateOp::Gte => cmp_numeric(got, &self.value, |a, b| a >= b),
            PredicateOp::Lt => cmp_numeric(got, &self.value, |a, b| a < b),
            PredicateOp::Lte => cmp_numeric(got, &self.value, |a, b| a <= b),
            PredicateOp::In => match (got.and_then(|v| Scalar::from_json(&v)), &self.value) {
                (Some(a), Some(PredicateValue::List(items))) => {
                    items.iter().any(|b| scalar_value_eq(&a, b))
                }
                _ => false,
            },
            PredicateOp::Contains => match (got, &self.value) {
                (Some(Value::String(haystack)), Some(PredicateValue::Scalar(Scalar::Str(needle)))) => {
                    haystack.contains(needle.as_str())
                }
                _ => false,
            },
        }
    }
}

fn scalar_value_eq(a: &Scalar, b: &Scalar) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn cmp_numeric(got: Option<Value>, expected: &Option<PredicateValue>, f: impl Fn(f64, f64) -> bool) -> bool {
    let Some(got_num) = got.and_then(|v| Scalar::from_json(&v)).and_then(|s| s.as_f64()) else {
        return false;
    };
    let Some(PredicateValue::Scalar(exp_s)) = expected else {
        return false;
    };
    let Some(exp_num) = exp_s.as_f64() else {
        return false;
    };
    f(got_num, exp_num)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhenClause {
    pub primary: LeafPredicate,
    pub and: Vec<LeafPredicate>,
}

impl WhenClause {
    pub fn eval(&self, context: &Value) -> bool {
        self.primary.eval(context) && self.and.iter().all(|p| p.eval(context))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractItem {
    pub alias: String,
    pub read: ReadPath,
    pub default: Option<Scalar>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmitAction {
    WakeAgent,
    LogOnly,
    NotifyHuman,
    Escalate,
    Drop,
}

impl EmitAction {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "wake_agent" => Some(Self::WakeAgent),
            "log_only" => Some(Self::LogOnly),
            "notify_human" => Some(Self::NotifyHuman),
            "escalate" => Some(Self::Escalate),
            "drop" => Some(Self::Drop),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WakeAgent => "wake_agent",
            Self::LogOnly => "log_only",
            Self::NotifyHuman => "notify_human",
            Self::Escalate => "escalate",
            Self::Drop => "drop",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::WakeAgent => 0,
            Self::LogOnly => 1,
            Self::NotifyHuman => 2,
            Self::Escalate => 3,
            Self::Drop => 4,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::WakeAgent),
            1 => Some(Self::LogOnly),
            2 => Some(Self::NotifyHuman),
            3 => Some(Self::Escalate),
            4 => Some(Self::Drop),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::WakeAgent => "wk",
            Self::LogOnly => "lg",
            Self::NotifyHuman => "nh",
            Self::Escalate => "es",
            Self::Drop => "dr",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "wk" | "wake_agent" => Some(Self::WakeAgent),
            "lg" | "log_only" => Some(Self::LogOnly),
            "nh" | "notify_human" => Some(Self::NotifyHuman),
            "es" | "escalate" => Some(Self::Escalate),
            "dr" | "drop" => Some(Self::Drop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Info),
            1 => Some(Self::Low),
            2 => Some(Self::Medium),
            3 => Some(Self::High),
            4 => Some(Self::Critical),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Info => "i",
            Self::Low => "l",
            Self::Medium => "m",
            Self::High => "h",
            Self::Critical => "c",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "i" | "info" => Some(Self::Info),
            "l" | "low" => Some(Self::Low),
            "m" | "medium" => Some(Self::Medium),
            "h" | "high" => Some(Self::High),
            "c" | "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitSpec {
    pub action: EmitAction,
    pub severity: Severity,
    pub channel: Option<String>,
    pub tags: Vec<String>,
}

/// Validated `wake-gate/v1` policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeGateDoc {
    pub id: String,
    pub version: u32,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub description: Option<String>,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub comment: Option<String>,
    pub event_source: EventSource,
    pub when: WhenClause,
    pub quiet_window_s: u32,
    pub extract: Vec<ExtractItem>,
    pub emit: EmitSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandoffStatus {
    InProgress,
    Blocked,
    ReadyForReview,
    Done,
    Failed,
}

impl HandoffStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "in_progress" => Some(Self::InProgress),
            "blocked" => Some(Self::Blocked),
            "ready_for_review" => Some(Self::ReadyForReview),
            "done" => Some(Self::Done),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::ReadyForReview => "ready_for_review",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::InProgress => 0,
            Self::Blocked => 1,
            Self::ReadyForReview => 2,
            Self::Done => 3,
            Self::Failed => 4,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::InProgress),
            1 => Some(Self::Blocked),
            2 => Some(Self::ReadyForReview),
            3 => Some(Self::Done),
            4 => Some(Self::Failed),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::InProgress => "ip",
            Self::Blocked => "bk",
            Self::ReadyForReview => "rr",
            Self::Done => "dn",
            Self::Failed => "fl",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "ip" | "in_progress" => Some(Self::InProgress),
            "bk" | "blocked" => Some(Self::Blocked),
            "rr" | "ready_for_review" => Some(Self::ReadyForReview),
            "dn" | "done" => Some(Self::Done),
            "fl" | "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSpec {
    pub id: String,
    pub title: String,
    pub from_agent: String,
    pub to_agent: String,
    pub next_action: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FactStatus {
    Active,
    Superseded,
    Refuted,
}

impl FactStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "superseded" => Some(Self::Superseded),
            "refuted" => Some(Self::Refuted),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Refuted => "refuted",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Superseded => 1,
            Self::Refuted => 2,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Active),
            1 => Some(Self::Superseded),
            2 => Some(Self::Refuted),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Active => "a",
            Self::Superseded => "s",
            Self::Refuted => "r",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "a" | "active" => Some(Self::Active),
            "s" | "superseded" => Some(Self::Superseded),
            "r" | "refuted" => Some(Self::Refuted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactItem {
    pub key: String,
    pub value: Scalar,
    pub status: FactStatus,
    pub supersedes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionStatus {
    Accepted,
    Rejected,
    Superseded,
    Deferred,
}

impl DecisionStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            "superseded" => Some(Self::Superseded),
            "deferred" => Some(Self::Deferred),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Superseded => "superseded",
            Self::Deferred => "deferred",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::Rejected => 1,
            Self::Superseded => 2,
            Self::Deferred => 3,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Accepted),
            1 => Some(Self::Rejected),
            2 => Some(Self::Superseded),
            3 => Some(Self::Deferred),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Accepted => "ac",
            Self::Rejected => "rj",
            Self::Superseded => "sp",
            Self::Deferred => "df",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "ac" | "accepted" => Some(Self::Accepted),
            "rj" | "rejected" => Some(Self::Rejected),
            "sp" | "superseded" => Some(Self::Superseded),
            "df" | "deferred" => Some(Self::Deferred),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionItem {
    pub id: String,
    pub summary: String,
    pub status: DecisionStatus,
    pub rationale: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockerItem {
    pub id: String,
    pub summary: String,
    pub severity: Severity,
    pub owner: Option<String>,
    pub resolved: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileAction {
    Read,
    Created,
    Modified,
    Deleted,
    Keep,
}

impl FileAction {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "created" => Some(Self::Created),
            "modified" => Some(Self::Modified),
            "deleted" => Some(Self::Deleted),
            "keep" => Some(Self::Keep),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Keep => "keep",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Read => 0,
            Self::Created => 1,
            Self::Modified => 2,
            Self::Deleted => 3,
            Self::Keep => 4,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Read),
            1 => Some(Self::Created),
            2 => Some(Self::Modified),
            3 => Some(Self::Deleted),
            4 => Some(Self::Keep),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Read => "r",
            Self::Created => "c",
            Self::Modified => "m",
            Self::Deleted => "d",
            Self::Keep => "k",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "r" | "read" => Some(Self::Read),
            "c" | "created" => Some(Self::Created),
            "m" | "modified" => Some(Self::Modified),
            "d" | "deleted" => Some(Self::Deleted),
            "k" | "keep" => Some(Self::Keep),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileItem {
    pub path: String,
    pub action: FileAction,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckOutcomeKind {
    Pass,
    Fail,
    Skip,
    Pending,
}

impl CheckOutcomeKind {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "skip" => Some(Self::Skip),
            "pending" => Some(Self::Pending),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Skip => "skip",
            Self::Pending => "pending",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Skip => 2,
            Self::Pending => 3,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Pass),
            1 => Some(Self::Fail),
            2 => Some(Self::Skip),
            3 => Some(Self::Pending),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Pass => "p",
            Self::Fail => "f",
            Self::Skip => "s",
            Self::Pending => "w",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "p" | "pass" => Some(Self::Pass),
            "f" | "fail" => Some(Self::Fail),
            "s" | "skip" => Some(Self::Skip),
            "w" | "pending" => Some(Self::Pending),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckItem {
    pub name: String,
    pub outcome: CheckOutcomeKind,
    pub detail: Option<String>,
}

/// Validated `handoff/v1` peer packet document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffDoc {
    pub id: String,
    pub version: u32,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub comment: Option<String>,
    pub task: TaskSpec,
    pub status: HandoffStatus,
    pub facts: Vec<FactItem>,
    pub decisions: Vec<DecisionItem>,
    pub blockers: Vec<BlockerItem>,
    pub files: Vec<FileItem>,
    pub checks: Vec<CheckItem>,
}

// ---------- `peer-handoff/v1` AST ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerHandoffStatus {
    InProgress,
    Blocked,
    Done,
    Handoff,
}

impl PeerHandoffStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "in_progress" => Some(Self::InProgress),
            "blocked" => Some(Self::Blocked),
            "done" => Some(Self::Done),
            "handoff" => Some(Self::Handoff),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Handoff => "handoff",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::InProgress => 0,
            Self::Blocked => 1,
            Self::Done => 2,
            Self::Handoff => 3,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::InProgress),
            1 => Some(Self::Blocked),
            2 => Some(Self::Done),
            3 => Some(Self::Handoff),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::InProgress => "ip",
            Self::Blocked => "bk",
            Self::Done => "dn",
            Self::Handoff => "ho",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "ip" | "in_progress" => Some(Self::InProgress),
            "bk" | "blocked" => Some(Self::Blocked),
            "dn" | "done" => Some(Self::Done),
            "ho" | "handoff" => Some(Self::Handoff),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveFactItem {
    pub key: String,
    pub value: Scalar,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClaimDisposition {
    Superseded,
    Refuted,
}

impl ClaimDisposition {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "superseded" => Some(Self::Superseded),
            "refuted" => Some(Self::Refuted),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Superseded => "superseded",
            Self::Refuted => "refuted",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Superseded => 0,
            Self::Refuted => 1,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Superseded),
            1 => Some(Self::Refuted),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Superseded => "s",
            Self::Refuted => "r",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "s" | "superseded" => Some(Self::Superseded),
            "r" | "refuted" => Some(Self::Refuted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersededClaimItem {
    pub key: String,
    pub value: Scalar,
    pub disposition: ClaimDisposition,
    pub reason: String,
    pub replaced_by: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerDecisionStatus {
    Accepted,
    Rejected,
}

impl PeerDecisionStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::Rejected => 1,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Accepted),
            1 => Some(Self::Rejected),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Accepted => "ac",
            Self::Rejected => "rj",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "ac" | "accepted" => Some(Self::Accepted),
            "rj" | "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDecisionItem {
    pub id: String,
    pub summary: String,
    pub status: PeerDecisionStatus,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBlockerItem {
    pub id: String,
    pub summary: String,
    pub resolved: bool,
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileCheckStatus {
    Pass,
    Fail,
    Pending,
    Verified,
}

impl FileCheckStatus {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "pending" => Some(Self::Pending),
            "verified" => Some(Self::Verified),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Pending => "pending",
            Self::Verified => "verified",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Pending => 2,
            Self::Verified => 3,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Pass),
            1 => Some(Self::Fail),
            2 => Some(Self::Pending),
            3 => Some(Self::Verified),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Pass => "p",
            Self::Fail => "f",
            Self::Pending => "w",
            Self::Verified => "v",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "p" | "pass" => Some(Self::Pass),
            "f" | "fail" => Some(Self::Fail),
            "w" | "pending" => Some(Self::Pending),
            "v" | "verified" => Some(Self::Verified),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFileItem {
    pub path: String,
    pub sha256_prefix: Option<String>,
    pub check_status: Option<FileCheckStatus>,
}

/// Validated `peer-handoff/v1` live peer-bus / subagent handoff packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHandoffDoc {
    pub id: String,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub comment: Option<String>,
    pub from_session: String,
    pub to_session: String,
    pub status: PeerHandoffStatus,
    pub active_facts: Vec<ActiveFactItem>,
    pub superseded_claims: Vec<SupersededClaimItem>,
    pub decisions: Vec<PeerDecisionItem>,
    pub open_blockers: Vec<PeerBlockerItem>,
    pub verified_files: Vec<VerifiedFileItem>,
    pub next_actions: Vec<String>,
}

// ---------- `tool-policy/v1` AST ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnViolation {
    Deny,
    Alert,
    Halt,
}

impl OnViolation {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "deny" => Some(Self::Deny),
            "alert" => Some(Self::Alert),
            "halt" => Some(Self::Halt),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Alert => "alert",
            Self::Halt => "halt",
        }
    }
    pub fn wire_code(&self) -> u8 {
        match self {
            Self::Deny => 0,
            Self::Alert => 1,
            Self::Halt => 2,
        }
    }
    pub fn from_wire_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Deny),
            1 => Some(Self::Alert),
            2 => Some(Self::Halt),
            _ => None,
        }
    }
    pub fn sig_short(&self) -> &'static str {
        match self {
            Self::Deny => "dn",
            Self::Alert => "al",
            Self::Halt => "ht",
        }
    }
    pub fn from_sig_short(s: &str) -> Option<Self> {
        match s {
            "dn" | "deny" => Some(Self::Deny),
            "al" | "alert" => Some(Self::Alert),
            "ht" | "halt" => Some(Self::Halt),
            _ => None,
        }
    }
}

/// Validated `tool-policy/v1` bounded agent tool execution policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPolicyDoc {
    pub id: String,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub description: Option<String>,
    /// Non-semantic authoring metadata (stripped by `normalize()`).
    pub comment: Option<String>,
    pub subject: String,
    pub allow_hosts: Vec<String>,
    pub allow_paths: Vec<String>,
    pub allow_commands: Vec<String>,
    pub max_steps: u32,
    pub max_tokens: u32,
    pub rate_per_min: u32,
    pub audit_filters: Vec<LeafPredicate>,
    pub on_violation: OnViolation,
}

impl ToolPolicyDoc {
    /// Evaluate whether any bounded audit filter predicate matches a JSON tool event context.
    pub fn matches_audit(&self, context: &Value) -> bool {
        self.audit_filters.iter().any(|p| p.eval(context))
    }
}

/// Unified typed AST for supported `sig-dsl-kit` schemas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Document {
    WakeGate(WakeGateDoc),
    Handoff(HandoffDoc),
    PeerHandoff(PeerHandoffDoc),
    ToolPolicy(ToolPolicyDoc),
}

impl Document {
    pub fn schema_kind(&self) -> SchemaKind {
        match self {
            Document::WakeGate(_) => SchemaKind::WakeGateV1,
            Document::Handoff(_) => SchemaKind::HandoffV1,
            Document::PeerHandoff(_) => SchemaKind::PeerHandoffV1,
            Document::ToolPolicy(_) => SchemaKind::ToolPolicyV1,
        }
    }

    pub fn schema_id(&self) -> &'static str {
        self.schema_kind().as_str()
    }
}
