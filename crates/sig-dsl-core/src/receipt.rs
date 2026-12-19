use crate::compile_json;
use crate::model::SchemaKind;
use crate::normalize::{content_digest, to_canonical_json, NORMALIZED_FORMAT_TAG};
use crate::read::{MAX_READ_INDEX, MAX_READ_STEPS};
use crate::schema::schema_json_for;
use crate::wire::{decode_wire, encode_wire, WIRE_VERSION};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const RECEIPT_VERSION: &str = "sig-dsl-receipt/1";
pub const RECEIPT_KEY_ENV: &str = "SIG_DSL_RECEIPT_KEY";
pub const DEFAULT_KEY_REL_HOME: &str = ".ilo/sig-dsl-receipt.key";
pub const MIN_KEY_BYTES: usize = 16;

#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("receipt key path `{0}` lies inside the project/workspace root `{1}`; external key required")]
    KeyInsideProjectDir(String, String),
    #[error("receipt key file `{0}` has insecure Unix permissions 0o{1:03o}; require 0600 or 0400")]
    InsecureKeyPermissions(String, u32),
    #[error("receipt key is missing: set ${RECEIPT_KEY_ENV} or create ~/{DEFAULT_KEY_REL_HOME} with 0600 permissions")]
    KeyMissing,
    #[error("receipt key is too short ({0} bytes; minimum {MIN_KEY_BYTES} bytes)")]
    WeakKey(usize),
    #[error("I/O error reading receipt key `{path}`: {source}")]
    KeyIo {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("source document failed 3-stage validation: {0}")]
    InvalidSource(String),
    #[error("wire bytes failed decode verification: {0}")]
    InvalidWire(String),
    #[error("unsupported receipt_version `{0}` (expected `{RECEIPT_VERSION}`)")]
    UnsupportedReceiptVersion(String),
    #[error("schema_id mismatch: receipt has `{expected}`, source has `{actual}`")]
    SchemaMismatch { expected: String, actual: String },
    #[error("schema_version mismatch: receipt has {expected}, source has {actual}")]
    SchemaVersionMismatch { expected: u32, actual: u32 },
    #[error("content_digest mismatch (source modified): receipt `{expected}` vs computed `{actual}`")]
    ContentDigestMismatch { expected: String, actual: String },
    #[error("wire_sha256 mismatch (wire modified): receipt `{expected}` vs computed `{actual}`")]
    WireDigestMismatch { expected: String, actual: String },
    #[error("policy_digest mismatch (schema/compiler policy changed): receipt `{expected}` vs current `{actual}`")]
    PolicyDigestMismatch { expected: String, actual: String },
    #[error("invalid receipt HMAC hex format")]
    InvalidHmacHex,
    #[error("HMAC-SHA256 verification failed (receipt tampered or wrong external key)")]
    HmacMismatch,
}

/// Cryptographically authenticated external-key receipt binding source, wire, and compiler policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_version: String,
    pub schema_version: u32,
    pub schema_id: String,
    pub content_digest: String,
    pub wire_sha256: String,
    pub policy_digest: String,
    pub timestamp_utc: String,
    pub hmac_sha256: String,
}

/// Compute the SHA-256 hex digest of the active schema and compiler policy constants.
pub fn policy_digest(kind: SchemaKind) -> String {
    let mut h = Sha256::new();
    h.update(b"sig-dsl-policy/1\0");
    h.update(NORMALIZED_FORMAT_TAG.as_bytes());
    h.update(b"\0");
    h.update(kind.as_str().as_bytes());
    h.update(b"\0");
    h.update([WIRE_VERSION]);
    h.update((MAX_READ_STEPS as u32).to_be_bytes());
    h.update((MAX_READ_INDEX as u32).to_be_bytes());
    h.update(schema_json_for(kind).as_bytes());
    hex::encode(h.finalize())
}

/// Compute lowercase SHA-256 hex digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Find the outermost project/workspace boundary for `start_dir` (git root or Cargo workspace root).
fn detect_project_boundaries(project_dir: &Path) -> Vec<PathBuf> {
    let canonical_start = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let mut boundaries = vec![canonical_start.clone()];

    let mut cur = canonical_start.as_path();
    while let Some(parent) = cur.parent() {
        if cur.join(".git").exists() || cur.join("Cargo.toml").exists() {
            if !boundaries.iter().any(|b| b == cur) {
                boundaries.push(cur.to_path_buf());
            }
        }
        cur = parent;
    }
    boundaries
}

/// Normalize a path lexically when canonicalize cannot yet resolve a missing leaf,
/// resolving symlinks on the longest existing ancestor.
fn resolve_path_for_boundary_check(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    // Canonicalize deepest existing ancestor + append remaining normalized components.
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    let mut resolved = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    // Strip `.` and resolve `..` components cleanly.
    let mut cleaned = PathBuf::new();
    for comp in resolved.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned
}

/// Enforce that `key_path` is strictly outside `project_dir` (and any enclosing git/Cargo root)
/// and has safe Unix permissions (`0600` or `0400`), then read raw key bytes.
pub fn load_external_key_from_path(
    key_path: &Path,
    project_dir: &Path,
) -> Result<Vec<u8>, ReceiptError> {
    let expanded = expand_tilde(key_path);
    let resolved_key = resolve_path_for_boundary_check(&expanded);
    let boundaries = detect_project_boundaries(project_dir);

    for root in &boundaries {
        if resolved_key.starts_with(root) {
            return Err(ReceiptError::KeyInsideProjectDir(
                resolved_key.display().to_string(),
                root.display().to_string(),
            ));
        }
    }

    let meta = fs::metadata(&expanded).map_err(|source| ReceiptError::KeyIo {
        path: expanded.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(ReceiptError::InsecureKeyPermissions(
                expanded.display().to_string(),
                mode,
            ));
        }
    }

    let raw = fs::read(&expanded).map_err(|source| ReceiptError::KeyIo {
        path: expanded.display().to_string(),
        source,
    })?;
    let trimmed = trim_key_bytes(&raw);
    if trimmed.len() < MIN_KEY_BYTES {
        return Err(ReceiptError::WeakKey(trimmed.len()));
    }
    Ok(trimmed)
}

/// Resolve the HMAC key using explicit `--key-file`, `$SIG_DSL_RECEIPT_KEY`, or `~/.ilo/sig-dsl-receipt.key`.
///
/// Refuses any key path located inside `project_dir` (or its workspace/git root).
pub fn resolve_external_key(
    explicit_key_file: Option<&Path>,
    project_dir: &Path,
) -> Result<Vec<u8>, ReceiptError> {
    if let Some(p) = explicit_key_file {
        return load_external_key_from_path(p, project_dir);
    }

    if let Ok(env_val) = std::env::var(RECEIPT_KEY_ENV) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            let looks_like_path = trimmed.starts_with('/')
                || trimmed.starts_with("./")
                || trimmed.starts_with("../")
                || trimmed.starts_with("~/")
                || Path::new(trimmed).exists();
            if looks_like_path {
                return load_external_key_from_path(Path::new(trimmed), project_dir);
            }
            let key_bytes = trimmed.as_bytes().to_vec();
            if key_bytes.len() < MIN_KEY_BYTES {
                return Err(ReceiptError::WeakKey(key_bytes.len()));
            }
            return Ok(key_bytes);
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let default_path = PathBuf::from(home).join(DEFAULT_KEY_REL_HOME);
        if default_path.exists() {
            return load_external_key_from_path(&default_path, project_dir);
        }
    }

    Err(ReceiptError::KeyMissing)
}

fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

fn trim_key_bytes(raw: &[u8]) -> Vec<u8> {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    raw[start..end].to_vec()
}

fn canonical_hmac_payload(
    receipt_version: &str,
    schema_version: u32,
    schema_id: &str,
    content_digest: &str,
    wire_sha256: &str,
    policy_digest: &str,
    timestamp_utc: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"sig-dsl-receipt-hmac/1\0");
    let push_len_str = |b: &mut Vec<u8>, s: &str| {
        b.extend_from_slice(&(s.len() as u32).to_be_bytes());
        b.extend_from_slice(s.as_bytes());
    };
    push_len_str(&mut buf, receipt_version);
    buf.extend_from_slice(&schema_version.to_be_bytes());
    push_len_str(&mut buf, schema_id);
    push_len_str(&mut buf, content_digest);
    push_len_str(&mut buf, wire_sha256);
    push_len_str(&mut buf, policy_digest);
    push_len_str(&mut buf, timestamp_utc);
    buf
}

fn compute_hmac_bytes(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload);
    mac.finalize().into_bytes().to_vec()
}

/// Compile `source_json`, encode binary wire bytes, and sign an authenticated `Receipt`.
pub fn sign_receipt(
    source_json: &str,
    key: &[u8],
) -> Result<(Receipt, Vec<u8>), ReceiptError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(ReceiptError::WeakKey(key.len()));
    }
    let doc = compile_json(source_json).map_err(|outcome| {
        ReceiptError::InvalidSource(
            outcome
                .diagnostics
                .first()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .unwrap_or_else(|| "validation failed".into()),
        )
    })?;

    let kind = doc.schema_kind();
    let digest = content_digest(&doc);
    let wire = encode_wire(&doc);
    let wire_hash = sha256_hex(&wire);
    let pol_hash = policy_digest(kind);
    let timestamp_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    let payload = canonical_hmac_payload(
        RECEIPT_VERSION,
        kind.schema_version(),
        kind.as_str(),
        &digest,
        &wire_hash,
        &pol_hash,
        &timestamp_utc,
    );
    let mac = compute_hmac_bytes(key, &payload);

    let receipt = Receipt {
        receipt_version: RECEIPT_VERSION.to_string(),
        schema_version: kind.schema_version(),
        schema_id: kind.as_str().to_string(),
        content_digest: digest,
        wire_sha256: wire_hash,
        policy_digest: pol_hash,
        timestamp_utc,
        hmac_sha256: hex::encode(mac),
    };

    Ok((receipt, wire))
}

/// Fail-closed verification of a `Receipt` against source JSON, optional wire bytes, and external key.
pub fn verify_receipt(
    receipt: &Receipt,
    source_json: &str,
    wire_bytes: Option<&[u8]>,
    key: &[u8],
) -> Result<(), ReceiptError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(ReceiptError::WeakKey(key.len()));
    }
    if receipt.receipt_version != RECEIPT_VERSION {
        return Err(ReceiptError::UnsupportedReceiptVersion(
            receipt.receipt_version.clone(),
        ));
    }

    // 1. Verify HMAC first (constant-time) before trusting any receipt claims.
    let provided_mac =
        hex::decode(&receipt.hmac_sha256).map_err(|_| ReceiptError::InvalidHmacHex)?;
    let payload = canonical_hmac_payload(
        &receipt.receipt_version,
        receipt.schema_version,
        &receipt.schema_id,
        &receipt.content_digest,
        &receipt.wire_sha256,
        &receipt.policy_digest,
        &receipt.timestamp_utc,
    );
    let expected_mac = compute_hmac_bytes(key, &payload);
    if provided_mac.len() != expected_mac.len() || !bool::from(provided_mac.ct_eq(&expected_mac)) {
        return Err(ReceiptError::HmacMismatch);
    }

    // 2. Re-run full 3-stage compiler pipeline on source JSON.
    let doc = compile_json(source_json).map_err(|outcome| {
        ReceiptError::InvalidSource(
            outcome
                .diagnostics
                .first()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .unwrap_or_else(|| "validation failed".into()),
        )
    })?;

    let kind = doc.schema_kind();
    if receipt.schema_id != kind.as_str() {
        return Err(ReceiptError::SchemaMismatch {
            expected: receipt.schema_id.clone(),
            actual: kind.as_str().to_string(),
        });
    }
    if receipt.schema_version != kind.schema_version() {
        return Err(ReceiptError::SchemaVersionMismatch {
            expected: receipt.schema_version,
            actual: kind.schema_version(),
        });
    }

    // 3. Verify canonical content digest.
    let actual_digest = content_digest(&doc);
    if receipt.content_digest != actual_digest {
        return Err(ReceiptError::ContentDigestMismatch {
            expected: receipt.content_digest.clone(),
            actual: actual_digest,
        });
    }

    // 4. Verify active compiler/schema policy digest.
    let actual_policy = policy_digest(kind);
    if receipt.policy_digest != actual_policy {
        return Err(ReceiptError::PolicyDigestMismatch {
            expected: receipt.policy_digest.clone(),
            actual: actual_policy,
        });
    }

    // 5. Verify compiled wire bytes digest (and supplied wire artifact if provided).
    let compiled_wire = encode_wire(&doc);
    let compiled_wire_hash = sha256_hex(&compiled_wire);
    if receipt.wire_sha256 != compiled_wire_hash {
        return Err(ReceiptError::WireDigestMismatch {
            expected: receipt.wire_sha256.clone(),
            actual: compiled_wire_hash,
        });
    }
    if let Some(supplied) = wire_bytes {
        let supplied_hash = sha256_hex(supplied);
        if receipt.wire_sha256 != supplied_hash {
            return Err(ReceiptError::WireDigestMismatch {
                expected: receipt.wire_sha256.clone(),
                actual: supplied_hash,
            });
        }
        // Also verify supplied wire decodes cleanly and matches canonical identity.
        let decoded = decode_wire(supplied).map_err(|e| ReceiptError::InvalidWire(e.to_string()))?;
        let decoded_digest = content_digest(&decoded);
        if decoded_digest != actual_digest {
            return Err(ReceiptError::ContentDigestMismatch {
                expected: actual_digest,
                actual: decoded_digest,
            });
        }
    }

    Ok(())
}

/// Fail-closed verification of a `Receipt` directly against binary `SDSL` wire bytes and external key.
pub fn verify_receipt_wire(
    receipt: &Receipt,
    wire_bytes: &[u8],
    key: &[u8],
) -> Result<(), ReceiptError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(ReceiptError::WeakKey(key.len()));
    }
    if receipt.receipt_version != RECEIPT_VERSION {
        return Err(ReceiptError::UnsupportedReceiptVersion(
            receipt.receipt_version.clone(),
        ));
    }

    // 1. Verify HMAC first (constant-time) before trusting any receipt fields.
    let provided_mac =
        hex::decode(&receipt.hmac_sha256).map_err(|_| ReceiptError::InvalidHmacHex)?;
    let payload = canonical_hmac_payload(
        &receipt.receipt_version,
        receipt.schema_version,
        &receipt.schema_id,
        &receipt.content_digest,
        &receipt.wire_sha256,
        &receipt.policy_digest,
        &receipt.timestamp_utc,
    );
    let expected_mac = compute_hmac_bytes(key, &payload);
    if provided_mac.len() != expected_mac.len() || !bool::from(provided_mac.ct_eq(&expected_mac)) {
        return Err(ReceiptError::HmacMismatch);
    }

    // 2. Verify raw wire SHA-256 before decoding.
    let actual_wire_hash = sha256_hex(wire_bytes);
    if receipt.wire_sha256 != actual_wire_hash {
        return Err(ReceiptError::WireDigestMismatch {
            expected: receipt.wire_sha256.clone(),
            actual: actual_wire_hash,
        });
    }

    // 3. Decode wire frame fail-closed (magic, version, flags, CRC-32, encoding_id, read paths).
    let decoded = decode_wire(wire_bytes).map_err(|e| ReceiptError::InvalidWire(e.to_string()))?;

    // 4. Re-validate decoded canonical JSON through full 3-stage compiler pipeline.
    let canon_json = serde_json::to_string(&to_canonical_json(&decoded))
        .map_err(|e| ReceiptError::InvalidSource(e.to_string()))?;
    let doc = compile_json(&canon_json).map_err(|outcome| {
        ReceiptError::InvalidSource(
            outcome
                .diagnostics
                .first()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .unwrap_or_else(|| "validation failed".into()),
        )
    })?;

    let kind = doc.schema_kind();
    if receipt.schema_id != kind.as_str() {
        return Err(ReceiptError::SchemaMismatch {
            expected: receipt.schema_id.clone(),
            actual: kind.as_str().to_string(),
        });
    }
    if receipt.schema_version != kind.schema_version() {
        return Err(ReceiptError::SchemaVersionMismatch {
            expected: receipt.schema_version,
            actual: kind.schema_version(),
        });
    }

    let actual_digest = content_digest(&doc);
    if receipt.content_digest != actual_digest {
        return Err(ReceiptError::ContentDigestMismatch {
            expected: receipt.content_digest.clone(),
            actual: actual_digest,
        });
    }

    let actual_policy = policy_digest(kind);
    if receipt.policy_digest != actual_policy {
        return Err(ReceiptError::PolicyDigestMismatch {
            expected: receipt.policy_digest.clone(),
            actual: actual_policy,
        });
    }

    let reencoded_hash = sha256_hex(&encode_wire(&doc));
    if receipt.wire_sha256 != reencoded_hash {
        return Err(ReceiptError::WireDigestMismatch {
            expected: receipt.wire_sha256.clone(),
            actual: reencoded_hash,
        });
    }

    Ok(())
}
