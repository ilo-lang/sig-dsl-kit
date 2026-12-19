use crate::error::{join_pointer, parse_codes, Diagnostic, Stage};
use serde_json::{Map, Number, Value};
use std::collections::HashSet;

/// Maximum accepted raw input length (256 KiB), matching SIL's strict bound.
pub const MAX_INPUT_BYTES: usize = 256 * 1024;
/// Maximum allowed JSON container nesting depth.
pub const MAX_JSON_DEPTH: usize = 32;

/// Stage 1: Strict RFC 8259 JSON parser.
///
/// Enforces:
/// - Input size <= 256 KiB (`DSL-P001`)
/// - Non-empty input (`DSL-P002`)
/// - Valid strict JSON syntax with no comments, trailing commas, single quotes, or invalid escapes (`DSL-P003`)
/// - Duplicate object key refusal AFTER Unicode escape decoding (`DSL-P004`)
/// - Maximum nesting depth 32 (`DSL-P005`)
/// - No trailing tokens after the root value (`DSL-P006`)
/// - Rejection of `NaN`, `Infinity`, `-Infinity`, and overflowing numbers (`DSL-P007`)
pub fn parse_strict_json(input: &str) -> Result<Value, Diagnostic> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(Diagnostic::new(
            Stage::Parse,
            parse_codes::INPUT_TOO_LARGE,
            "/",
            format!(
                "Input size {} bytes exceeds maximum allowed {} bytes (256 KiB)",
                input.len(),
                MAX_INPUT_BYTES
            ),
            "Reduce the document payload below 256 KiB.",
        ));
    }

    let bytes = input.as_bytes();
    let mut parser = Parser { bytes, pos: 0 };
    parser.skip_ws();
    if parser.pos >= parser.bytes.len() {
        return Err(Diagnostic::new(
            Stage::Parse,
            parse_codes::EMPTY_INPUT,
            "/",
            "Input is empty or contains only whitespace",
            "Provide a complete JSON object matching `wake-gate/v1`, `handoff/v1`, `peer-handoff/v1`, or `tool-policy/v1`.",
        ));
    }

    let val = parser.parse_value("", 0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(Diagnostic::new(
            Stage::Parse,
            parse_codes::TRAILING_DATA,
            "/",
            format!(
                "Unexpected trailing content at byte offset {}",
                parser.pos
            ),
            "Emit a single JSON object with no trailing commentary, fences, or extra tokens.",
        ));
    }

    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn starts_with(&self, s: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(s)
    }

    fn parse_value(&mut self, path: &str, depth: usize) -> Result<Value, Diagnostic> {
        self.skip_ws();
        let display_path = if path.is_empty() { "/" } else { path };

        let Some(b) = self.peek() else {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                display_path,
                format!("Unexpected end of JSON input at byte {}", self.pos),
                "Complete the JSON value with valid RFC 8259 syntax.",
            ));
        };

        // Explicit check for JavaScript/Python non-finite literals.
        if self.starts_with(b"NaN")
            || self.starts_with(b"Infinity")
            || self.starts_with(b"-Infinity")
            || self.starts_with(b"+Infinity")
        {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::NON_FINITE_NUMBER,
                display_path,
                format!(
                    "Non-finite numeric literal (NaN/Infinity) is forbidden at byte {}",
                    self.pos
                ),
                "Replace NaN or Infinity with a finite JSON number.",
            ));
        }

        match b {
            b'{' => self.parse_object(path, depth + 1),
            b'[' => self.parse_array(path, depth + 1),
            b'"' => self.parse_string(display_path).map(Value::String),
            b't' => self.parse_literal(b"true", Value::Bool(true), display_path),
            b'f' => self.parse_literal(b"false", Value::Bool(false), display_path),
            b'n' => self.parse_literal(b"null", Value::Null, display_path),
            b'-' | b'0'..=b'9' => self.parse_number(display_path),
            b'/' => Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                display_path,
                format!("Comments are not permitted in strict JSON at byte {}", self.pos),
                "Remove `//` or `/* ... */` comments; use the optional `comment` string field instead.",
            )),
            b'\'' => Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                display_path,
                format!(
                    "Single-quoted string is invalid in strict JSON at byte {}",
                    self.pos
                ),
                "Use double quotes `\"...\"` for all JSON keys and string values.",
            )),
            _ => Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                display_path,
                format!(
                    "Unexpected token byte 0x{:02x} at offset {}",
                    b, self.pos
                ),
                "Ensure the document is strict RFC 8259 JSON.",
            )),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: Value,
        path: &str,
    ) -> Result<Value, Diagnostic> {
        if self.starts_with(expected) {
            self.pos += expected.len();
            // Ensure literal is not immediately followed by identifier characters (e.g. `truee`)
            if let Some(next) = self.peek() {
                if next.is_ascii_alphanumeric() || next == b'_' {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        path,
                        format!("Invalid literal token at byte {}", self.pos),
                        "Use exact lowercase JSON literals `true`, `false`, or `null`.",
                    ));
                }
            }
            Ok(val)
        } else {
            Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                path,
                format!("Invalid literal at byte {}", self.pos),
                "Use valid RFC 8259 JSON literals (`true`, `false`, `null`).",
            ))
        }
    }

    fn parse_object(&mut self, path: &str, depth: usize) -> Result<Value, Diagnostic> {
        let display_path = if path.is_empty() { "/" } else { path };
        if depth > MAX_JSON_DEPTH {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::MAX_DEPTH_EXCEEDED,
                display_path,
                format!("JSON nesting depth exceeds maximum limit of {MAX_JSON_DEPTH}"),
                "Flatten nested containers to stay within the 32-level nesting limit.",
            ));
        }

        self.pos += 1; // consume '{'
        self.skip_ws();

        let mut map = Map::new();
        let mut seen = HashSet::new();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::INVALID_JSON_SYNTAX,
                    display_path,
                    format!(
                        "Expected double-quoted object key at byte {}",
                        self.pos
                    ),
                    "Quote all object keys with double quotes and remove any trailing commas.",
                ));
            }
            let key = self.parse_string(display_path)?;
            let child_path = join_pointer(path, &key);
            if !seen.insert(key.clone()) {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::DUPLICATE_KEY,
                    child_path,
                    format!(
                        "Duplicate object key `{key}` detected after JSON escape decoding"
                    ),
                    "Remove the duplicate key so every property in the object is unique.",
                ));
            }

            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::INVALID_JSON_SYNTAX,
                    child_path,
                    format!("Expected `:` after object key `{key}` at byte {}", self.pos),
                    "Separate each object key and value with a colon `:`.",
                ));
            }
            self.pos += 1;

            let val = self.parse_value(&child_path, depth)?;
            map.insert(key, val);

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(Diagnostic::new(
                            Stage::Parse,
                            parse_codes::INVALID_JSON_SYNTAX,
                            display_path,
                            format!("Trailing comma in object at byte {}", self.pos),
                            "Remove the trailing comma before `}`.",
                        ));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        display_path,
                        format!("Expected `,` or `}}` in object at byte {}", self.pos),
                        "Check for missing commas or unclosed braces.",
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, path: &str, depth: usize) -> Result<Value, Diagnostic> {
        let display_path = if path.is_empty() { "/" } else { path };
        if depth > MAX_JSON_DEPTH {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::MAX_DEPTH_EXCEEDED,
                display_path,
                format!("JSON nesting depth exceeds maximum limit of {MAX_JSON_DEPTH}"),
                "Flatten nested containers to stay within the 32-level nesting limit.",
            ));
        }

        self.pos += 1; // consume '['
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }

        let mut idx = 0usize;
        loop {
            let child_path = join_pointer(path, &idx.to_string());
            let val = self.parse_value(&child_path, depth)?;
            items.push(val);
            idx += 1;

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return Err(Diagnostic::new(
                            Stage::Parse,
                            parse_codes::INVALID_JSON_SYNTAX,
                            display_path,
                            format!("Trailing comma in array at byte {}", self.pos),
                            "Remove the trailing comma before `]`.",
                        ));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        display_path,
                        format!("Expected `,` or `]` in array at byte {}", self.pos),
                        "Check for missing commas or unclosed brackets.",
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self, path: &str) -> Result<String, Diagnostic> {
        self.pos += 1; // consume opening '"'
        let mut out = String::new();

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(Diagnostic::new(
                            Stage::Parse,
                            parse_codes::INVALID_JSON_SYNTAX,
                            path,
                            "Unterminated escape sequence in string",
                            "Close the string literal and complete the escape sequence.",
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4(path)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by low surrogate \uDC00..\uDFFF
                                if !self.starts_with(b"\\u") {
                                    return Err(Diagnostic::new(
                                        Stage::Parse,
                                        parse_codes::INVALID_JSON_SYNTAX,
                                        path,
                                        "Unpaired UTF-16 high surrogate escape in string",
                                        "Provide a valid UTF-16 surrogate pair or UTF-8 character.",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4(path)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Diagnostic::new(
                                        Stage::Parse,
                                        parse_codes::INVALID_JSON_SYNTAX,
                                        path,
                                        "Invalid UTF-16 low surrogate escape in string",
                                        "Provide a valid UTF-16 surrogate pair.",
                                    ));
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    Diagnostic::new(
                                        Stage::Parse,
                                        parse_codes::INVALID_JSON_SYNTAX,
                                        path,
                                        "Invalid Unicode scalar value from surrogate pair",
                                        "Replace with a valid Unicode escape.",
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(Diagnostic::new(
                                    Stage::Parse,
                                    parse_codes::INVALID_JSON_SYNTAX,
                                    path,
                                    "Unpaired UTF-16 low surrogate escape in string",
                                    "Remove the unpaired surrogate escape.",
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    Diagnostic::new(
                                        Stage::Parse,
                                        parse_codes::INVALID_JSON_SYNTAX,
                                        path,
                                        "Invalid Unicode escape in string",
                                        "Use a valid 4-hex-digit Unicode escape.",
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(Diagnostic::new(
                                Stage::Parse,
                                parse_codes::INVALID_JSON_SYNTAX,
                                path,
                                format!("Invalid escape character `\\{}` in string", esc as char),
                                "Only valid JSON escapes (\\\", \\\\, \\/, \\b, \\f, \\n, \\r, \\t, \\uXXXX) are permitted.",
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        path,
                        format!(
                            "Unescaped control character 0x{:02x} in string at byte {}",
                            b, self.pos
                        ),
                        "Escape control characters using `\\n`, `\\t`, or `\\u00XX`.",
                    ));
                }
                _ => {
                    // Since input is `&str`, slice from self.pos is valid UTF-8.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        Diagnostic::new(
                            Stage::Parse,
                            parse_codes::INVALID_JSON_SYNTAX,
                            path,
                            "Invalid UTF-8 byte sequence in string",
                            "Encode the input as valid UTF-8.",
                        )
                    })?;
                    let ch = rest.chars().next().unwrap();
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }

        Err(Diagnostic::new(
            Stage::Parse,
            parse_codes::INVALID_JSON_SYNTAX,
            path,
            "Unterminated JSON string literal",
            "Add the closing double quote `\"`.",
        ))
    }

    fn parse_hex4(&mut self, path: &str) -> Result<u16, Diagnostic> {
        if self.pos + 4 > self.bytes.len() {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::INVALID_JSON_SYNTAX,
                path,
                "Truncated \\uXXXX Unicode escape sequence",
                "Provide exactly four hexadecimal digits after \\u.",
            ));
        }
        let slice = &self.bytes[self.pos..self.pos + 4];
        let mut acc: u16 = 0;
        for &b in slice {
            let v = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        path,
                        "Non-hexadecimal digit in \\uXXXX escape sequence",
                        "Use only 0-9 or a-f/A-F in \\uXXXX escapes.",
                    ));
                }
            };
            acc = (acc << 4) | v;
        }
        self.pos += 4;
        Ok(acc)
    }

    fn parse_number(&mut self, path: &str) -> Result<Value, Diagnostic> {
        let start = self.pos;

        if self.peek() == Some(b'-') {
            self.pos += 1;
        }

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Diagnostic::new(
                        Stage::Parse,
                        parse_codes::INVALID_JSON_SYNTAX,
                        path,
                        format!("Leading zero in JSON number at byte {}", start),
                        "Remove leading zeros from numeric literals.",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::INVALID_JSON_SYNTAX,
                    path,
                    format!("Malformed JSON number at byte {}", start),
                    "Write a valid RFC 8259 numeric literal.",
                ));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::INVALID_JSON_SYNTAX,
                    path,
                    format!("Decimal point must be followed by digits at byte {}", self.pos),
                    "Include at least one digit after `.` in decimal numbers.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Diagnostic::new(
                    Stage::Parse,
                    parse_codes::INVALID_JSON_SYNTAX,
                    path,
                    format!("Exponent must be followed by digits at byte {}", self.pos),
                    "Include digits after `e`/`E` in scientific notation.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if !is_float {
            if raw == "-0" {
                let n = Number::from_f64(-0.0).unwrap();
                return Ok(Value::Number(n));
            }
            if let Ok(i) = raw.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = raw.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
        }

        let f = raw.parse::<f64>().map_err(|_| {
            Diagnostic::new(
                Stage::Parse,
                parse_codes::NON_FINITE_NUMBER,
                path,
                format!("Number `{raw}` cannot be represented as a finite IEEE 754 float"),
                "Use a finite JSON number within IEEE 754 range.",
            )
        })?;
        if !f.is_finite() {
            return Err(Diagnostic::new(
                Stage::Parse,
                parse_codes::NON_FINITE_NUMBER,
                path,
                format!("Number `{raw}` overflows to non-finite float"),
                "Use a finite JSON number within IEEE 754 double range.",
            ));
        }
        let num = Number::from_f64(f).ok_or_else(|| {
            Diagnostic::new(
                Stage::Parse,
                parse_codes::NON_FINITE_NUMBER,
                path,
                format!("Number `{raw}` is not representable as finite JSON number"),
                "Use a finite JSON number.",
            )
        })?;
        Ok(Value::Number(num))
    }
}
