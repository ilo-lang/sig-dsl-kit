use serde::{Deserialize, Serialize};
use std::fmt;

/// Strictly ordered 3-stage refusal pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Parse,
    Schema,
    Semantic,
}

impl Stage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Stage::Parse => "parse",
            Stage::Schema => "schema",
            Stage::Semantic => "semantic",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable structured diagnostic emitted on refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub stage: Stage,
    pub code: String,
    pub path: String,
    pub message: String,
    pub fix_hint: String,
}

impl Diagnostic {
    pub fn new(
        stage: Stage,
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            code: code.into(),
            path: path.into(),
            message: message.into(),
            fix_hint: fix_hint.into(),
        }
    }
}

/// Structured check outcome returned by the 3-stage compiler pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOutcome {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_stage: Option<Stage>,
    pub diagnostics: Vec<Diagnostic>,
}

impl CheckOutcome {
    pub fn success(schema_id: String, content_digest: String) -> Self {
        Self {
            ok: true,
            schema_id: Some(schema_id),
            content_digest: Some(content_digest),
            failed_stage: None,
            diagnostics: Vec::new(),
        }
    }

    pub fn failure(stage: Stage, diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            ok: false,
            schema_id: None,
            content_digest: None,
            failed_stage: Some(stage),
            diagnostics,
        }
    }
}

/// Error codes for Stage 1 (Parse).
pub mod parse_codes {
    pub const INPUT_TOO_LARGE: &str = "DSL-P001";
    pub const EMPTY_INPUT: &str = "DSL-P002";
    pub const INVALID_JSON_SYNTAX: &str = "DSL-P003";
    pub const DUPLICATE_KEY: &str = "DSL-P004";
    pub const MAX_DEPTH_EXCEEDED: &str = "DSL-P005";
    pub const TRAILING_DATA: &str = "DSL-P006";
    pub const NON_FINITE_NUMBER: &str = "DSL-P007";
}

/// Error codes for Stage 2 (Schema).
pub mod schema_codes {
    pub const ROOT_NOT_OBJECT: &str = "DSL-S001";
    pub const UNKNOWN_OR_MISSING_SCHEMA: &str = "DSL-S002";
    pub const MISSING_REQUIRED_FIELD: &str = "DSL-S003";
    pub const UNKNOWN_FIELD: &str = "DSL-S004";
    pub const TYPE_MISMATCH: &str = "DSL-S005";
    pub const INVALID_ENUM: &str = "DSL-S006";
    pub const STRING_CONSTRAINT: &str = "DSL-S007";
    pub const NUMBER_CONSTRAINT: &str = "DSL-S008";
    pub const ARRAY_LENGTH: &str = "DSL-S009";
}

/// Error codes for Stage 3 (Semantic).
pub mod semantic_codes {
    pub const READ_INVALID_ROOT: &str = "DSL-M001";
    pub const READ_SYNTAX_OR_INJECTION: &str = "DSL-M002";
    pub const READ_DEPTH_EXCEEDED: &str = "DSL-M003";
    pub const READ_TERMINAL_CHAINED: &str = "DSL-M004";
    pub const PREDICATE_INCOMPATIBLE: &str = "DSL-M005";
    pub const DUPLICATE_EXTRACT_ALIAS: &str = "DSL-M006";
    pub const EMIT_POLICY_INVARIANT: &str = "DSL-M007";
    pub const READ_INDEX_INVALID: &str = "DSL-M008";
    pub const BLANK_TEXT_FIELD: &str = "DSL-M009";
    pub const DUPLICATE_FACT_KEY: &str = "DSL-M010";
    pub const INVALID_FACT_SUPERSEDES: &str = "DSL-M011";
    pub const ACTIVE_SUPERSEDED_CONTRADICTION: &str = "DSL-M012";
    pub const DUPLICATE_DECISION_ID: &str = "DSL-M013";
    pub const DUPLICATE_BLOCKER_ID: &str = "DSL-M014";
    pub const BLOCKED_WITHOUT_UNRESOLVED_BLOCKER: &str = "DSL-M015";
    pub const DONE_WITH_UNRESOLVED_BLOCKER: &str = "DSL-M016";
    pub const UNSAFE_FILE_PATH: &str = "DSL-M017";
    pub const DUPLICATE_FILE_PATH: &str = "DSL-M018";
    pub const DUPLICATE_CHECK_NAME: &str = "DSL-M019";
    pub const DONE_WITH_FAILED_CHECK: &str = "DSL-M020";
    pub const UNSAFE_HOST_POLICY: &str = "DSL-M021";
    pub const UNSAFE_COMMAND_POLICY: &str = "DSL-M022";
    pub const MISSING_FILE_VERIFICATION: &str = "DSL-M023";
    pub const INVALID_PEER_HANDOFF_STATE: &str = "DSL-M024";
}

/// Format a JSON Pointer segment (RFC 6901).
pub fn join_pointer(base: &str, segment: &str) -> String {
    let escaped = segment.replace('~', "~0").replace('/', "~1");
    if base.is_empty() || base == "/" {
        format!("/{escaped}")
    } else {
        format!("{base}/{escaped}")
    }
}
