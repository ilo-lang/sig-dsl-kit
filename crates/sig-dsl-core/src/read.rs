use crate::error::{semantic_codes, Diagnostic, Stage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Maximum number of steps allowed after the root identifier.
pub const MAX_READ_STEPS: usize = 4;
/// Maximum allowed non-negative array index.
pub const MAX_READ_INDEX: u16 = 1024;
/// Maximum identifier length for a field step.
pub const MAX_FIELD_LEN: usize = 64;

/// Allowlisted top-level read roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadRoot {
    Event,
    Payload,
    State,
    Meta,
}

impl ReadRoot {
    pub fn from_ident(s: &str) -> Option<Self> {
        match s {
            "event" => Some(ReadRoot::Event),
            "payload" => Some(ReadRoot::Payload),
            "state" => Some(ReadRoot::State),
            "meta" => Some(ReadRoot::Meta),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ReadRoot::Event => "event",
            ReadRoot::Payload => "payload",
            ReadRoot::State => "state",
            ReadRoot::Meta => "meta",
        }
    }

    pub fn wire_code(&self) -> u8 {
        match self {
            ReadRoot::Event => 0,
            ReadRoot::Payload => 1,
            ReadRoot::State => 2,
            ReadRoot::Meta => 3,
        }
    }

    pub fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(ReadRoot::Event),
            1 => Some(ReadRoot::Payload),
            2 => Some(ReadRoot::State),
            3 => Some(ReadRoot::Meta),
            _ => None,
        }
    }
}

/// Single step in a bounded non-executable read path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReadStep {
    Field(String),
    Index(u16),
    Len,
    Exists,
}

impl ReadStep {
    pub fn is_terminal(&self) -> bool {
        matches!(self, ReadStep::Len | ReadStep::Exists)
    }
}

/// Parsed, validated, non-executable read path (`read := root step*`, max 4 steps).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadPath {
    pub root: ReadRoot,
    pub steps: Vec<ReadStep>,
}

impl ReadPath {
    pub fn terminal_kind(&self) -> Option<&ReadStep> {
        self.steps.last().filter(|s| s.is_terminal())
    }
}

impl fmt::Display for ReadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.root.as_str())?;
        for step in &self.steps {
            match step {
                ReadStep::Field(name) => write!(f, ".{name}")?,
                ReadStep::Index(idx) => write!(f, "[{idx}]")?,
                ReadStep::Len => f.write_str(".len()")?,
                ReadStep::Exists => f.write_str(".exists()")?,
            }
        }
        Ok(())
    }
}

/// Forbidden dunder / prototype property names refused as defence-in-depth.
fn is_forbidden_field(name: &str) -> bool {
    (name.starts_with("__") && name.ends_with("__"))
        || matches!(name, "__proto__" | "prototype" | "constructor")
}

/// Parse a bounded non-executable read expression.
///
/// Grammar:
/// ```text
/// read  := root step{0..4}
/// root  := "event" | "payload" | "state" | "meta"
/// step  := "." field | "[" index "]" | ".len()" | ".exists()"
/// field := [a-zA-Z_][a-zA-Z0-9_]{0,63}
/// index := "0" | [1-9][0-9]{0,3}  (<= 1024)
/// ```
///
/// Refuses whitespace, quotes, non-ASCII bytes, shell/Python syntax (`eval`,
/// `__import__`, arbitrary `(...)`, `;`, `$`, backticks, operators), deep chains
/// (`> 4` steps), chained terminal calls (`.len().x`), and negative/out-of-range indices.
pub fn parse_read(expr: &str, json_path: &str) -> Result<ReadPath, Diagnostic> {
    if expr.is_empty() {
        return Err(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::READ_SYNTAX_OR_INJECTION,
            json_path,
            "Read path cannot be empty",
            "Start with an allowlisted root: `event`, `payload`, `state`, or `meta`.",
        ));
    }

    // First pass: reject any non-ASCII or disallowed character immediately so
    // shell/Python injection tokens (quotes, whitespace, `;`, `$`, backticks, operators)
    // always produce DSL-M002 deterministically.
    for (idx, b) in expr.bytes().enumerate() {
        let allowed = b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'.' | b'[' | b']' | b'(' | b')');
        if !allowed {
            return Err(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::READ_SYNTAX_OR_INJECTION,
                json_path,
                format!(
                    "Disallowed character `{}` (byte 0x{:02x}) at index {} in read path `{}`",
                    if b.is_ascii_graphic() {
                        (b as char).to_string()
                    } else {
                        "non-printable/whitespace".to_string()
                    },
                    b,
                    idx,
                    expr
                ),
                "Use only `root` (`event`|`payload`|`state`|`meta`) followed by `.field`, `[index]`, `.len()`, or `.exists()` with no spaces, quotes, or operators.",
            ));
        }
    }

    let bytes = expr.as_bytes();
    let mut pos = 0usize;

    // Parse root identifier.
    if !matches!(bytes[pos], b'a'..=b'z' | b'A'..=b'Z' | b'_') {
        return Err(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::READ_SYNTAX_OR_INJECTION,
            json_path,
            format!("Read path `{expr}` must start with an identifier root"),
            "Start with one of `event`, `payload`, `state`, or `meta`.",
        ));
    }
    let root_start = pos;
    while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        pos += 1;
    }
    let root_str = &expr[root_start..pos];

    // If immediately followed by `(`, this is an arbitrary function call like `eval(...)` or `__import__(...)`.
    if pos < bytes.len() && bytes[pos] == b'(' {
        return Err(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::READ_SYNTAX_OR_INJECTION,
            json_path,
            format!("Arbitrary function call `{root_str}(...)` is forbidden in read paths"),
            "Read paths are non-executable; only terminal `.len()` and `.exists()` are allowed after an allowlisted root.",
        ));
    }

    let Some(root) = ReadRoot::from_ident(root_str) else {
        // If parentheses appear anywhere in the expression, classify as syntax/injection;
        // otherwise classify as unknown root.
        if expr.contains('(') || expr.contains(')') {
            return Err(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::READ_SYNTAX_OR_INJECTION,
                json_path,
                format!("Forbidden call expression in read path `{expr}`"),
                "Start with an allowlisted root (`event`, `payload`, `state`, `meta`) and avoid function calls.",
            ));
        }
        return Err(Diagnostic::new(
            Stage::Semantic,
            semantic_codes::READ_INVALID_ROOT,
            json_path,
            format!("Unknown read root `{root_str}` in `{expr}`"),
            "Use one of the four allowlisted roots: `event`, `payload`, `state`, or `meta`.",
        ));
    };

    let mut steps: Vec<ReadStep> = Vec::new();
    let mut had_terminal = false;

    while pos < bytes.len() {
        if had_terminal {
            return Err(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::READ_TERMINAL_CHAINED,
                json_path,
                format!(
                    "Cannot chain additional step after terminal `.len()` or `.exists()` in `{expr}`"
                ),
                "Place `.len()` or `.exists()` only as the final step of a read path.",
            ));
        }

        match bytes[pos] {
            b'.' => {
                pos += 1;
                if pos >= bytes.len() || !matches!(bytes[pos], b'a'..=b'z' | b'A'..=b'Z' | b'_') {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_SYNTAX_OR_INJECTION,
                        json_path,
                        format!("Expected field identifier after `.` at index {pos} in `{expr}`"),
                        "Write `.field_name` using ASCII letters, digits, and underscores.",
                    ));
                }
                let field_start = pos;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_')
                {
                    pos += 1;
                }
                let field = &expr[field_start..pos];
                if field.len() > MAX_FIELD_LEN {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_SYNTAX_OR_INJECTION,
                        json_path,
                        format!("Field name `{field}` exceeds maximum length of {MAX_FIELD_LEN}"),
                        "Shorten the field name to 64 characters or fewer.",
                    ));
                }

                if pos < bytes.len() && bytes[pos] == b'(' {
                    // Only `.len()` and `.exists()` with empty argument lists are valid.
                    if pos + 1 >= bytes.len() || bytes[pos + 1] != b')' {
                        return Err(Diagnostic::new(
                            Stage::Semantic,
                            semantic_codes::READ_SYNTAX_OR_INJECTION,
                            json_path,
                            format!("Method call with arguments or unclosed parenthesis in `{expr}`"),
                            "Only zero-argument `.len()` and `.exists()` are supported.",
                        ));
                    }
                    pos += 2;
                    let step = match field {
                        "len" => ReadStep::Len,
                        "exists" => ReadStep::Exists,
                        _ => {
                            return Err(Diagnostic::new(
                                Stage::Semantic,
                                semantic_codes::READ_SYNTAX_OR_INJECTION,
                                json_path,
                                format!("Unsupported method call `.{field}()` in read path `{expr}`"),
                                "Only `.len()` and `.exists()` are permitted; arbitrary method calls are refused.",
                            ));
                        }
                    };
                    had_terminal = true;
                    steps.push(step);
                } else {
                    if is_forbidden_field(field) {
                        return Err(Diagnostic::new(
                            Stage::Semantic,
                            semantic_codes::READ_SYNTAX_OR_INJECTION,
                            json_path,
                            format!("Forbidden dunder/prototype field `{field}` in read path `{expr}`"),
                            "Access only plain data fields; dunder and prototype attributes are disallowed.",
                        ));
                    }
                    steps.push(ReadStep::Field(field.to_string()));
                }
            }
            b'[' => {
                pos += 1;
                let idx_start = pos;
                while pos < bytes.len() && bytes[pos] != b']' {
                    pos += 1;
                }
                if pos >= bytes.len() || bytes[pos] != b']' {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_SYNTAX_OR_INJECTION,
                        json_path,
                        format!("Unclosed `[` in read path `{expr}`"),
                        "Close index steps with `]`, e.g. `payload.items[0]`.",
                    ));
                }
                let raw_idx = &expr[idx_start..pos];
                pos += 1; // consume ']'

                if raw_idx.is_empty() || !raw_idx.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_SYNTAX_OR_INJECTION,
                        json_path,
                        format!("Bracket subscript `[{raw_idx}]` must be a non-negative integer in `{expr}`"),
                        "Use a non-negative integer index `[0]`..`[1024]`; string subscripts and expressions are disallowed.",
                    ));
                }
                if raw_idx.len() > 1 && raw_idx.starts_with('0') {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_INDEX_INVALID,
                        json_path,
                        format!("Array index `[{raw_idx}]` must not have leading zeros"),
                        "Write canonical integer indices without leading zeros (e.g. `[1]`, not `[01]`).",
                    ));
                }
                let Ok(idx) = raw_idx.parse::<u16>() else {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_INDEX_INVALID,
                        json_path,
                        format!("Array index `[{raw_idx}]` exceeds maximum allowed index {MAX_READ_INDEX}"),
                        "Use an array index between 0 and 1024 inclusive.",
                    ));
                };
                if idx > MAX_READ_INDEX {
                    return Err(Diagnostic::new(
                        Stage::Semantic,
                        semantic_codes::READ_INDEX_INVALID,
                        json_path,
                        format!("Array index `[{idx}]` exceeds maximum allowed index {MAX_READ_INDEX}"),
                        "Use an array index between 0 and 1024 inclusive.",
                    ));
                }
                steps.push(ReadStep::Index(idx));
            }
            _ => {
                return Err(Diagnostic::new(
                    Stage::Semantic,
                    semantic_codes::READ_SYNTAX_OR_INJECTION,
                    json_path,
                    format!(
                        "Unexpected token `{}` at index {} in read path `{}`",
                        bytes[pos] as char, pos, expr
                    ),
                    "Chain steps only with `.field`, `[index]`, `.len()`, or `.exists()`.",
                ));
            }
        }

        if steps.len() > MAX_READ_STEPS {
            return Err(Diagnostic::new(
                Stage::Semantic,
                semantic_codes::READ_DEPTH_EXCEEDED,
                json_path,
                format!(
                    "Read path `{expr}` exceeds maximum depth of {MAX_READ_STEPS} steps"
                ),
                "Shorten the read path to at most 4 steps after the root (`event`, `payload`, `state`, `meta`).",
            ));
        }
    }

    Ok(ReadPath { root, steps })
}

/// Safe, non-executable in-memory evaluation of a parsed `ReadPath` against a JSON context object.
///
/// Context is expected to be a JSON object with top-level keys `"event"`, `"payload"`,
/// `"state"`, and/or `"meta"`. Missing fields or type mismatches return `None`
/// (except `.exists()`, which always returns `Some(Value::Bool(false))` when missing/null).
pub fn eval_read(path: &ReadPath, context: &Value) -> Option<Value> {
    let mut current: Option<&Value> = context.get(path.root.as_str());

    for step in &path.steps {
        match step {
            ReadStep::Field(name) => {
                current = current.and_then(|v| v.as_object()).and_then(|o| o.get(name));
            }
            ReadStep::Index(idx) => {
                current = current
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.get(*idx as usize));
            }
            ReadStep::Len => {
                let len = match current {
                    Some(Value::Array(a)) => a.len(),
                    Some(Value::Object(o)) => o.len(),
                    Some(Value::String(s)) => s.chars().count(),
                    _ => return None,
                };
                return Some(Value::from(len as u64));
            }
            ReadStep::Exists => {
                let exists = matches!(current, Some(v) if !v.is_null());
                return Some(Value::Bool(exists));
            }
        }
    }

    current.cloned()
}
