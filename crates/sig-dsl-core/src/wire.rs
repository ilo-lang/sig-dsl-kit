use crate::model::{
    ActiveFactItem, BlockerItem, CheckItem, CheckOutcomeKind, ClaimDisposition, DecisionItem,
    DecisionStatus, Document, EmitAction, EmitSpec, EventSource, ExtractItem, FactItem, FactStatus,
    FileAction, FileCheckStatus, FileItem, HandoffDoc, HandoffStatus, LeafPredicate, OnViolation,
    PeerBlockerItem, PeerDecisionItem, PeerDecisionStatus, PeerHandoffDoc, PeerHandoffStatus,
    PredicateOp, PredicateValue, Scalar, SchemaKind, Severity, SupersededClaimItem, TaskSpec,
    ToolPolicyDoc, VerifiedFileItem, WakeGateDoc, WhenClause, SCHEMA_HANDOFF_V1,
    SCHEMA_PEER_HANDOFF_V1, SCHEMA_TOOL_POLICY_V1, SCHEMA_WAKE_GATE_V1,
};
use crate::normalize::normalize_document;
use crate::read::{parse_read, ReadPath, ReadRoot, ReadStep, MAX_READ_INDEX, MAX_READ_STEPS};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

/// 4-byte binary frame magic header (`SDSL` = SIG-DSL).
pub const WIRE_MAGIC: &[u8; 4] = b"SDSL";
/// Current binary wire protocol version byte.
pub const WIRE_VERSION: u8 = 1;
/// SIG v7 compact text packet version number.
pub const SIG_TEXT_VERSION: i64 = 7;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("wire frame too short ({0} bytes; minimum is 19 bytes)")]
    TooShort(usize),
    #[error("invalid wire magic header (expected SDSL)")]
    InvalidMagic,
    #[error("unsupported wire version {0} (expected {WIRE_VERSION})")]
    UnsupportedVersion(u8),
    #[error("unsupported non-zero wire flags 0x{0:02x}")]
    UnsupportedFlags(u8),
    #[error("CRC-32 mismatch: expected 0x{expected:08x}, computed 0x{actual:08x}")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error("unknown 64-bit encoding_id 0x{0:016x}")]
    UnknownEncodingId(u64),
    #[error("frame length mismatch: declared payload {declared} bytes, actual {actual} bytes")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("unexpected end of wire payload")]
    UnexpectedEof,
    #[error("trailing {0} unread bytes inside wire payload")]
    TrailingPayloadBytes(usize),
    #[error("varint overflow or malformed LEB128 encoding")]
    InvalidVarint,
    #[error("invalid UTF-8 string in wire payload")]
    InvalidUtf8,
    #[error("invalid string table reference {0}")]
    InvalidStringRef(usize),
    #[error("invalid enum/tag code {kind}={code}")]
    InvalidTag { kind: &'static str, code: u8 },
    #[error("non-finite float bit pattern in wire payload")]
    NonFiniteFloat,
    #[error("invalid read path in wire payload: {0}")]
    InvalidReadPath(String),
    #[error("invalid SIG v7 text packet: {0}")]
    InvalidSigText(String),
}

/// Compute the 64-bit `encoding_id` as the first 8 bytes of `SHA-256(schema_id)` (big-endian).
pub fn encoding_id(schema_id: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(schema_id.as_bytes());
    let digest = h.finalize();
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

pub fn encoding_id_for_kind(kind: SchemaKind) -> u64 {
    encoding_id(kind.as_str())
}

pub fn schema_kind_from_encoding_id(id: u64) -> Option<SchemaKind> {
    if id == encoding_id(SCHEMA_WAKE_GATE_V1) {
        Some(SchemaKind::WakeGateV1)
    } else if id == encoding_id(SCHEMA_HANDOFF_V1) {
        Some(SchemaKind::HandoffV1)
    } else if id == encoding_id(SCHEMA_PEER_HANDOFF_V1) {
        Some(SchemaKind::PeerHandoffV1)
    } else if id == encoding_id(SCHEMA_TOOL_POLICY_V1) {
        Some(SchemaKind::ToolPolicyV1)
    } else {
        None
    }
}

/// Standard IEEE 802.3 CRC-32 checksum.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ---------- Varint helpers ----------

fn write_uvarint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn read_uvarint(buf: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let &b = buf.get(*pos).ok_or(WireError::UnexpectedEof)?;
        *pos += 1;
        if shift >= 64 {
            return Err(WireError::InvalidVarint);
        }
        let low = (b & 0x7F) as u64;
        if shift == 63 && low > 1 {
            return Err(WireError::InvalidVarint);
        }
        result |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

// ---------- Frame-local string dictionary ----------

struct StringPoolBuilder {
    counts: HashMap<String, usize>,
    order: Vec<String>,
}

impl StringPoolBuilder {
    fn new() -> Self {
        Self {
            counts: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn visit(&mut self, s: &str) {
        if s.len() < 3 {
            return;
        }
        let entry = self.counts.entry(s.to_string()).or_insert_with(|| {
            self.order.push(s.to_string());
            0
        });
        *entry += 1;
    }

    fn finish(self) -> (Vec<String>, HashMap<String, usize>) {
        // Put any string occurring >= 2 times into the deduplicated frame dictionary.
        let mut table = Vec::new();
        let mut index = HashMap::new();
        for s in self.order {
            if self.counts.get(&s).copied().unwrap_or(0) >= 2 && table.len() < 256 {
                let idx = table.len();
                index.insert(s.clone(), idx);
                table.push(s);
            }
        }
        (table, index)
    }
}

fn collect_read_strings(r: &ReadPath, pool: &mut StringPoolBuilder) {
    for step in &r.steps {
        if let ReadStep::Field(f) = step {
            pool.visit(f);
        }
    }
}

fn collect_scalar_strings(s: &Scalar, pool: &mut StringPoolBuilder) {
    if let Scalar::Str(v) = s {
        pool.visit(v);
    }
}

fn collect_leaf_strings(p: &LeafPredicate, pool: &mut StringPoolBuilder) {
    collect_read_strings(&p.read, pool);
    if let Some(ref v) = p.value {
        match v {
            PredicateValue::Scalar(s) => collect_scalar_strings(s, pool),
            PredicateValue::List(items) => {
                for item in items {
                    collect_scalar_strings(item, pool);
                }
            }
        }
    }
}

fn collect_doc_strings(doc: &Document) -> (Vec<String>, HashMap<String, usize>) {
    let mut pool = StringPoolBuilder::new();
    match doc {
        Document::WakeGate(w) => {
            pool.visit(&w.id);
            collect_leaf_strings(&w.when.primary, &mut pool);
            for p in &w.when.and {
                collect_leaf_strings(p, &mut pool);
            }
            for e in &w.extract {
                pool.visit(&e.alias);
                collect_read_strings(&e.read, &mut pool);
                if let Some(ref d) = e.default {
                    collect_scalar_strings(d, &mut pool);
                }
            }
            if let Some(ref ch) = w.emit.channel {
                pool.visit(ch);
            }
            for t in &w.emit.tags {
                pool.visit(t);
            }
        }
        Document::Handoff(h) => {
            pool.visit(&h.id);
            pool.visit(&h.task.id);
            pool.visit(&h.task.title);
            pool.visit(&h.task.from_agent);
            pool.visit(&h.task.to_agent);
            pool.visit(&h.task.next_action);
            for f in &h.facts {
                pool.visit(&f.key);
                collect_scalar_strings(&f.value, &mut pool);
                if let Some(ref sup) = f.supersedes {
                    pool.visit(sup);
                }
            }
            for d in &h.decisions {
                pool.visit(&d.id);
                pool.visit(&d.summary);
                if let Some(ref rat) = d.rationale {
                    pool.visit(rat);
                }
            }
            for b in &h.blockers {
                pool.visit(&b.id);
                pool.visit(&b.summary);
                if let Some(ref o) = b.owner {
                    pool.visit(o);
                }
            }
            for f in &h.files {
                pool.visit(&f.path);
                if let Some(ref d) = f.digest {
                    pool.visit(d);
                }
            }
            for c in &h.checks {
                pool.visit(&c.name);
                if let Some(ref d) = c.detail {
                    pool.visit(d);
                }
            }
        }
        Document::PeerHandoff(p) => {
            pool.visit(&p.id);
            pool.visit(&p.from_session);
            pool.visit(&p.to_session);
            for f in &p.active_facts {
                pool.visit(&f.key);
                collect_scalar_strings(&f.value, &mut pool);
                pool.visit(&f.source);
            }
            for c in &p.superseded_claims {
                pool.visit(&c.key);
                collect_scalar_strings(&c.value, &mut pool);
                pool.visit(&c.reason);
                if let Some(ref rep) = c.replaced_by {
                    pool.visit(rep);
                }
            }
            for d in &p.decisions {
                pool.visit(&d.id);
                pool.visit(&d.summary);
                pool.visit(&d.rationale);
            }
            for b in &p.open_blockers {
                pool.visit(&b.id);
                pool.visit(&b.summary);
                if let Some(ref o) = b.owner {
                    pool.visit(o);
                }
            }
            for f in &p.verified_files {
                pool.visit(&f.path);
                if let Some(ref sha) = f.sha256_prefix {
                    pool.visit(sha);
                }
            }
            for act in &p.next_actions {
                pool.visit(act);
            }
        }
        Document::ToolPolicy(t) => {
            pool.visit(&t.id);
            pool.visit(&t.subject);
            for h in &t.allow_hosts {
                pool.visit(h);
            }
            for p in &t.allow_paths {
                pool.visit(p);
            }
            for c in &t.allow_commands {
                pool.visit(c);
            }
            for pred in &t.audit_filters {
                collect_leaf_strings(pred, &mut pool);
            }
        }
    }
    pool.finish()
}

struct WireWriter<'a> {
    out: Vec<u8>,
    dict: &'a HashMap<String, usize>,
}

impl<'a> WireWriter<'a> {
    fn write_str(&mut self, s: &str) {
        if let Some(&idx) = self.dict.get(s) {
            // Low bit = 1 => dictionary reference
            write_uvarint(&mut self.out, ((idx as u64) << 1) | 1);
        } else {
            // Low bit = 0 => inline length-prefixed UTF-8
            write_uvarint(&mut self.out, (s.len() as u64) << 1);
            self.out.extend_from_slice(s.as_bytes());
        }
    }

    fn write_scalar(&mut self, s: &Scalar) {
        match s {
            Scalar::Bool(false) => self.out.push(0x00),
            Scalar::Bool(true) => self.out.push(0x01),
            Scalar::Int(i) => {
                self.out.push(0x02);
                write_uvarint(&mut self.out, zigzag_encode(*i));
            }
            Scalar::Float(f) => {
                self.out.push(0x03);
                self.out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            Scalar::Str(v) => {
                self.out.push(0x04);
                self.write_str(v);
            }
        }
    }

    fn write_read_path(&mut self, r: &ReadPath) {
        let header = (r.root.wire_code() << 4) | (r.steps.len() as u8);
        self.out.push(header);
        for step in &r.steps {
            match step {
                ReadStep::Field(name) => {
                    self.out.push(0x01);
                    self.write_str(name);
                }
                ReadStep::Index(idx) => {
                    self.out.push(0x02);
                    write_uvarint(&mut self.out, *idx as u64);
                }
                ReadStep::Len => self.out.push(0x03),
                ReadStep::Exists => self.out.push(0x04),
            }
        }
    }

    fn write_leaf(&mut self, p: &LeafPredicate) {
        self.write_read_path(&p.read);
        let val_tag: u8 = match &p.value {
            None => 0,
            Some(PredicateValue::Scalar(_)) => 1,
            Some(PredicateValue::List(_)) => 2,
        };
        // Pack op (low 4 bits) and value kind (bits 4..6) into 1 byte.
        self.out.push((val_tag << 4) | p.op.wire_code());
        match &p.value {
            None => {}
            Some(PredicateValue::Scalar(s)) => self.write_scalar(s),
            Some(PredicateValue::List(items)) => {
                write_uvarint(&mut self.out, items.len() as u64);
                for item in items {
                    self.write_scalar(item);
                }
            }
        }
    }
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
    dict: Vec<String>,
}

impl<'a> WireReader<'a> {
    fn read_u8(&mut self) -> Result<u8, WireError> {
        let &b = self.buf.get(self.pos).ok_or(WireError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_uvarint(&mut self) -> Result<u64, WireError> {
        read_uvarint(self.buf, &mut self.pos)
    }

    fn read_raw_str(&mut self) -> Result<String, WireError> {
        let len = self.read_uvarint()? as usize;
        let end = self.pos.checked_add(len).ok_or(WireError::UnexpectedEof)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::UnexpectedEof)?;
        self.pos = end;
        std::str::from_utf8(slice)
            .map(String::from)
            .map_err(|_| WireError::InvalidUtf8)
    }

    fn read_str(&mut self) -> Result<String, WireError> {
        let tagged = self.read_uvarint()?;
        if (tagged & 1) == 1 {
            let idx = (tagged >> 1) as usize;
            self.dict
                .get(idx)
                .cloned()
                .ok_or(WireError::InvalidStringRef(idx))
        } else {
            let len = (tagged >> 1) as usize;
            let end = self.pos.checked_add(len).ok_or(WireError::UnexpectedEof)?;
            let slice = self.buf.get(self.pos..end).ok_or(WireError::UnexpectedEof)?;
            self.pos = end;
            std::str::from_utf8(slice)
                .map(String::from)
                .map_err(|_| WireError::InvalidUtf8)
        }
    }

    fn read_scalar(&mut self) -> Result<Scalar, WireError> {
        let tag = self.read_u8()?;
        match tag {
            0x00 => Ok(Scalar::Bool(false)),
            0x01 => Ok(Scalar::Bool(true)),
            0x02 => {
                let z = self.read_uvarint()?;
                Ok(Scalar::Int(zigzag_decode(z)))
            }
            0x03 => {
                let end = self.pos.checked_add(8).ok_or(WireError::UnexpectedEof)?;
                let slice = self.buf.get(self.pos..end).ok_or(WireError::UnexpectedEof)?;
                self.pos = end;
                let bits = u64::from_be_bytes(slice.try_into().unwrap());
                let f = f64::from_bits(bits);
                if !f.is_finite() {
                    return Err(WireError::NonFiniteFloat);
                }
                Ok(Scalar::Float(f))
            }
            0x04 => self.read_str().map(Scalar::Str),
            other => Err(WireError::InvalidTag {
                kind: "scalar",
                code: other,
            }),
        }
    }

    fn read_read_path(&mut self) -> Result<ReadPath, WireError> {
        let header = self.read_u8()?;
        let root_code = header >> 4;
        let step_count = (header & 0x0F) as usize;
        let root = ReadRoot::from_wire_code(root_code).ok_or(WireError::InvalidTag {
            kind: "read_root",
            code: root_code,
        })?;
        if step_count > MAX_READ_STEPS {
            return Err(WireError::InvalidReadPath(format!(
                "step count {step_count} exceeds max {MAX_READ_STEPS}"
            )));
        }
        let mut steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            let tag = self.read_u8()?;
            match tag {
                0x01 => steps.push(ReadStep::Field(self.read_str()?)),
                0x02 => {
                    let idx = self.read_uvarint()?;
                    if idx > MAX_READ_INDEX as u64 {
                        return Err(WireError::InvalidReadPath(format!(
                            "index {idx} exceeds max {MAX_READ_INDEX}"
                        )));
                    }
                    steps.push(ReadStep::Index(idx as u16));
                }
                0x03 => steps.push(ReadStep::Len),
                0x04 => steps.push(ReadStep::Exists),
                other => {
                    return Err(WireError::InvalidTag {
                        kind: "read_step",
                        code: other,
                    })
                }
            }
        }
        let candidate = ReadPath { root, steps };
        // Re-verify grammar invariants fail-closed.
        parse_read(&candidate.to_string(), "/wire")
            .map_err(|d| WireError::InvalidReadPath(d.message))
    }

    fn read_leaf(&mut self) -> Result<LeafPredicate, WireError> {
        let read = self.read_read_path()?;
        let packed = self.read_u8()?;
        let op_code = packed & 0x0F;
        let val_tag = packed >> 4;
        let op = PredicateOp::from_wire_code(op_code).ok_or(WireError::InvalidTag {
            kind: "predicate_op",
            code: op_code,
        })?;
        let value = match val_tag {
            0 => None,
            1 => Some(PredicateValue::Scalar(self.read_scalar()?)),
            2 => {
                let len = self.read_uvarint()? as usize;
                let mut items = Vec::with_capacity(len.min(16));
                for _ in 0..len {
                    items.push(self.read_scalar()?);
                }
                Some(PredicateValue::List(items))
            }
            other => {
                return Err(WireError::InvalidTag {
                    kind: "predicate_value",
                    code: other,
                })
            }
        };
        Ok(LeafPredicate { read, op, value })
    }
}

/// Compile a validated document into a compact, schema-bound, CRC-protected binary wire frame.
pub fn encode_wire(doc: &Document) -> Vec<u8> {
    let norm = normalize_document(doc);
    let (table, dict) = collect_doc_strings(&norm);

    let mut writer = WireWriter {
        out: Vec::with_capacity(128),
        dict: &dict,
    };

    // Write frame-local string dictionary.
    write_uvarint(&mut writer.out, table.len() as u64);
    for s in &table {
        write_uvarint(&mut writer.out, s.len() as u64);
        writer.out.extend_from_slice(s.as_bytes());
    }

    match &norm {
        Document::WakeGate(w) => {
            writer.write_str(&w.id);
            write_uvarint(&mut writer.out, w.version as u64);
            writer.out.push(w.event_source.wire_code());
            write_uvarint(&mut writer.out, w.quiet_window_s as u64);
            writer.write_leaf(&w.when.primary);
            write_uvarint(&mut writer.out, w.when.and.len() as u64);
            for p in &w.when.and {
                writer.write_leaf(p);
            }
            write_uvarint(&mut writer.out, w.extract.len() as u64);
            for e in &w.extract {
                let has_def = u8::from(e.default.is_some());
                writer.out.push(has_def);
                writer.write_str(&e.alias);
                writer.write_read_path(&e.read);
                if let Some(ref d) = e.default {
                    writer.write_scalar(d);
                }
            }
            // Emit: pack action (low 4 bits), severity (bits 4..7), has_channel (bit 7)
            let packed_emit = w.emit.action.wire_code()
                | (w.emit.severity.wire_code() << 4)
                | (u8::from(w.emit.channel.is_some()) << 7);
            writer.out.push(packed_emit);
            if let Some(ref ch) = w.emit.channel {
                writer.write_str(ch);
            }
            write_uvarint(&mut writer.out, w.emit.tags.len() as u64);
            for t in &w.emit.tags {
                writer.write_str(t);
            }
        }
        Document::Handoff(h) => {
            writer.write_str(&h.id);
            write_uvarint(&mut writer.out, h.version as u64);
            writer.out.push(h.status.wire_code());
            writer.write_str(&h.task.id);
            writer.write_str(&h.task.title);
            writer.write_str(&h.task.from_agent);
            writer.write_str(&h.task.to_agent);
            writer.write_str(&h.task.next_action);

            write_uvarint(&mut writer.out, h.facts.len() as u64);
            for f in &h.facts {
                let flags = f.status.wire_code() | (u8::from(f.supersedes.is_some()) << 4);
                writer.out.push(flags);
                writer.write_str(&f.key);
                writer.write_scalar(&f.value);
                if let Some(ref sup) = f.supersedes {
                    writer.write_str(sup);
                }
            }

            write_uvarint(&mut writer.out, h.decisions.len() as u64);
            for d in &h.decisions {
                let flags = d.status.wire_code() | (u8::from(d.rationale.is_some()) << 4);
                writer.out.push(flags);
                writer.write_str(&d.id);
                writer.write_str(&d.summary);
                if let Some(ref rat) = d.rationale {
                    writer.write_str(rat);
                }
            }

            write_uvarint(&mut writer.out, h.blockers.len() as u64);
            for b in &h.blockers {
                let flags = b.severity.wire_code()
                    | (u8::from(b.resolved) << 4)
                    | (u8::from(b.owner.is_some()) << 5);
                writer.out.push(flags);
                writer.write_str(&b.id);
                writer.write_str(&b.summary);
                if let Some(ref o) = b.owner {
                    writer.write_str(o);
                }
            }

            write_uvarint(&mut writer.out, h.files.len() as u64);
            for f in &h.files {
                let flags = f.action.wire_code() | (u8::from(f.digest.is_some()) << 4);
                writer.out.push(flags);
                writer.write_str(&f.path);
                if let Some(ref dig) = f.digest {
                    writer.write_str(dig);
                }
            }

            write_uvarint(&mut writer.out, h.checks.len() as u64);
            for c in &h.checks {
                let flags = c.outcome.wire_code() | (u8::from(c.detail.is_some()) << 4);
                writer.out.push(flags);
                writer.write_str(&c.name);
                if let Some(ref det) = c.detail {
                    writer.write_str(det);
                }
            }
        }
        Document::PeerHandoff(p) => {
            writer.write_str(&p.id);
            writer.write_str(&p.from_session);
            writer.write_str(&p.to_session);
            writer.out.push(p.status.wire_code());

            write_uvarint(&mut writer.out, p.active_facts.len() as u64);
            for f in &p.active_facts {
                writer.write_str(&f.key);
                writer.write_scalar(&f.value);
                writer.write_str(&f.source);
            }

            write_uvarint(&mut writer.out, p.superseded_claims.len() as u64);
            for c in &p.superseded_claims {
                let flags = c.disposition.wire_code() | (u8::from(c.replaced_by.is_some()) << 4);
                writer.out.push(flags);
                writer.write_str(&c.key);
                writer.write_scalar(&c.value);
                writer.write_str(&c.reason);
                if let Some(ref rep) = c.replaced_by {
                    writer.write_str(rep);
                }
            }

            write_uvarint(&mut writer.out, p.decisions.len() as u64);
            for d in &p.decisions {
                writer.out.push(d.status.wire_code());
                writer.write_str(&d.id);
                writer.write_str(&d.summary);
                writer.write_str(&d.rationale);
            }

            write_uvarint(&mut writer.out, p.open_blockers.len() as u64);
            for b in &p.open_blockers {
                let flags = u8::from(b.resolved) | (u8::from(b.owner.is_some()) << 1);
                writer.out.push(flags);
                writer.write_str(&b.id);
                writer.write_str(&b.summary);
                if let Some(ref own) = b.owner {
                    writer.write_str(own);
                }
            }

            write_uvarint(&mut writer.out, p.verified_files.len() as u64);
            for f in &p.verified_files {
                let cs_bits = match f.check_status {
                    None => 0x00,
                    Some(cs) => 0x04 | (cs.wire_code() << 4),
                };
                let flags = u8::from(f.sha256_prefix.is_some()) | cs_bits;
                writer.out.push(flags);
                writer.write_str(&f.path);
                if let Some(ref sha) = f.sha256_prefix {
                    writer.write_str(sha);
                }
            }

            write_uvarint(&mut writer.out, p.next_actions.len() as u64);
            for act in &p.next_actions {
                writer.write_str(act);
            }
        }
        Document::ToolPolicy(t) => {
            writer.write_str(&t.id);
            writer.write_str(&t.subject);
            writer.out.push(t.on_violation.wire_code());
            write_uvarint(&mut writer.out, t.max_steps as u64);
            write_uvarint(&mut writer.out, t.max_tokens as u64);
            write_uvarint(&mut writer.out, t.rate_per_min as u64);

            write_uvarint(&mut writer.out, t.allow_hosts.len() as u64);
            for h in &t.allow_hosts {
                writer.write_str(h);
            }
            write_uvarint(&mut writer.out, t.allow_paths.len() as u64);
            for p in &t.allow_paths {
                writer.write_str(p);
            }
            write_uvarint(&mut writer.out, t.allow_commands.len() as u64);
            for c in &t.allow_commands {
                writer.write_str(c);
            }
            write_uvarint(&mut writer.out, t.audit_filters.len() as u64);
            for pred in &t.audit_filters {
                writer.write_leaf(pred);
            }
        }
    }

    let payload = writer.out;
    let enc_id = encoding_id_for_kind(norm.schema_kind());

    let mut frame = Vec::with_capacity(20 + payload.len());
    frame.extend_from_slice(WIRE_MAGIC);
    frame.push(WIRE_VERSION);
    frame.push(0x00); // flags
    frame.extend_from_slice(&enc_id.to_be_bytes());
    write_uvarint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);

    let crc = crc32_ieee(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    frame
}

/// Fail-closed binary wire decoder: checks magic, version, flags, CRC-32, exact length framing,
/// 64-bit `encoding_id`, string dictionary, and typed payload invariants.
pub fn decode_wire(bytes: &[u8]) -> Result<Document, WireError> {
    if bytes.len() < 19 {
        return Err(WireError::TooShort(bytes.len()));
    }
    if &bytes[0..4] != WIRE_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let version = bytes[4];
    if version != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }
    let flags = bytes[5];
    if flags != 0 {
        return Err(WireError::UnsupportedFlags(flags));
    }

    let body_end = bytes.len() - 4;
    let expected_crc = u32::from_be_bytes(bytes[body_end..].try_into().unwrap());
    let actual_crc = crc32_ieee(&bytes[..body_end]);
    if expected_crc != actual_crc {
        return Err(WireError::CrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let enc_id = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
    let kind = schema_kind_from_encoding_id(enc_id).ok_or(WireError::UnknownEncodingId(enc_id))?;

    let mut pos = 14usize;
    let declared_len = read_uvarint(&bytes[..body_end], &mut pos)? as usize;
    let actual_len = body_end - pos;
    if declared_len != actual_len {
        return Err(WireError::LengthMismatch {
            declared: declared_len,
            actual: actual_len,
        });
    }

    let payload = &bytes[pos..body_end];
    let mut reader = WireReader {
        buf: payload,
        pos: 0,
        dict: Vec::new(),
    };

    let dict_len = reader.read_uvarint()? as usize;
    let mut dict = Vec::with_capacity(dict_len.min(256));
    for _ in 0..dict_len {
        dict.push(reader.read_raw_str()?);
    }
    reader.dict = dict;

    let doc = match kind {
        SchemaKind::WakeGateV1 => {
            let id = reader.read_str()?;
            let version = reader.read_uvarint()? as u32;
            let src_code = reader.read_u8()?;
            let event_source = EventSource::from_wire_code(src_code).ok_or(WireError::InvalidTag {
                kind: "event_source",
                code: src_code,
            })?;
            let quiet_window_s = reader.read_uvarint()? as u32;
            let primary = reader.read_leaf()?;
            let and_len = reader.read_uvarint()? as usize;
            let mut and = Vec::with_capacity(and_len.min(4));
            for _ in 0..and_len {
                and.push(reader.read_leaf()?);
            }
            let ext_len = reader.read_uvarint()? as usize;
            let mut extract = Vec::with_capacity(ext_len.min(12));
            for _ in 0..ext_len {
                let has_def = reader.read_u8()?;
                if has_def > 1 {
                    return Err(WireError::InvalidTag {
                        kind: "extract_has_default",
                        code: has_def,
                    });
                }
                let alias = reader.read_str()?;
                let read = reader.read_read_path()?;
                let default = if has_def == 1 {
                    Some(reader.read_scalar()?)
                } else {
                    None
                };
                extract.push(ExtractItem {
                    alias,
                    read,
                    default,
                });
            }
            let packed_emit = reader.read_u8()?;
            let act_code = packed_emit & 0x0F;
            let sev_code = (packed_emit >> 4) & 0x07;
            let has_ch = (packed_emit >> 7) & 0x01;
            let action = EmitAction::from_wire_code(act_code).ok_or(WireError::InvalidTag {
                kind: "emit_action",
                code: act_code,
            })?;
            let severity = Severity::from_wire_code(sev_code).ok_or(WireError::InvalidTag {
                kind: "severity",
                code: sev_code,
            })?;
            let channel = if has_ch == 1 {
                Some(reader.read_str()?)
            } else {
                None
            };
            let tags_len = reader.read_uvarint()? as usize;
            let mut tags = Vec::with_capacity(tags_len.min(8));
            for _ in 0..tags_len {
                tags.push(reader.read_str()?);
            }
            Document::WakeGate(WakeGateDoc {
                id,
                version,
                description: None,
                comment: None,
                event_source,
                when: WhenClause { primary, and },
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
        SchemaKind::HandoffV1 => {
            let id = reader.read_str()?;
            let version = reader.read_uvarint()? as u32;
            let st_code = reader.read_u8()?;
            let status = HandoffStatus::from_wire_code(st_code).ok_or(WireError::InvalidTag {
                kind: "handoff_status",
                code: st_code,
            })?;
            let task = TaskSpec {
                id: reader.read_str()?,
                title: reader.read_str()?,
                from_agent: reader.read_str()?,
                to_agent: reader.read_str()?,
                next_action: reader.read_str()?,
            };

            let facts_len = reader.read_uvarint()? as usize;
            let mut facts = Vec::with_capacity(facts_len.min(32));
            for _ in 0..facts_len {
                let flags = reader.read_u8()?;
                let st = FactStatus::from_wire_code(flags & 0x0F).ok_or(WireError::InvalidTag {
                    kind: "fact_status",
                    code: flags & 0x0F,
                })?;
                let has_sup = (flags >> 4) & 0x01;
                let key = reader.read_str()?;
                let value = reader.read_scalar()?;
                let supersedes = if has_sup == 1 {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                facts.push(FactItem {
                    key,
                    value,
                    status: st,
                    supersedes,
                });
            }

            let dec_len = reader.read_uvarint()? as usize;
            let mut decisions = Vec::with_capacity(dec_len.min(16));
            for _ in 0..dec_len {
                let flags = reader.read_u8()?;
                let st =
                    DecisionStatus::from_wire_code(flags & 0x0F).ok_or(WireError::InvalidTag {
                        kind: "decision_status",
                        code: flags & 0x0F,
                    })?;
                let has_rat = (flags >> 4) & 0x01;
                let did = reader.read_str()?;
                let summary = reader.read_str()?;
                let rationale = if has_rat == 1 {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                decisions.push(DecisionItem {
                    id: did,
                    summary,
                    status: st,
                    rationale,
                });
            }

            let blk_len = reader.read_uvarint()? as usize;
            let mut blockers = Vec::with_capacity(blk_len.min(16));
            for _ in 0..blk_len {
                let flags = reader.read_u8()?;
                let severity =
                    Severity::from_wire_code(flags & 0x0F).ok_or(WireError::InvalidTag {
                        kind: "blocker_severity",
                        code: flags & 0x0F,
                    })?;
                let resolved = ((flags >> 4) & 0x01) == 1;
                let has_owner = ((flags >> 5) & 0x01) == 1;
                let bid = reader.read_str()?;
                let summary = reader.read_str()?;
                let owner = if has_owner {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                blockers.push(BlockerItem {
                    id: bid,
                    summary,
                    severity,
                    owner,
                    resolved,
                });
            }

            let files_len = reader.read_uvarint()? as usize;
            let mut files = Vec::with_capacity(files_len.min(32));
            for _ in 0..files_len {
                let flags = reader.read_u8()?;
                let action =
                    FileAction::from_wire_code(flags & 0x0F).ok_or(WireError::InvalidTag {
                        kind: "file_action",
                        code: flags & 0x0F,
                    })?;
                let has_dig = ((flags >> 4) & 0x01) == 1;
                let path = reader.read_str()?;
                let digest = if has_dig {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                files.push(FileItem {
                    path,
                    action,
                    digest,
                });
            }

            let chk_len = reader.read_uvarint()? as usize;
            let mut checks = Vec::with_capacity(chk_len.min(16));
            for _ in 0..chk_len {
                let flags = reader.read_u8()?;
                let outcome =
                    CheckOutcomeKind::from_wire_code(flags & 0x0F).ok_or(WireError::InvalidTag {
                        kind: "check_outcome",
                        code: flags & 0x0F,
                    })?;
                let has_det = ((flags >> 4) & 0x01) == 1;
                let name = reader.read_str()?;
                let detail = if has_det {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                checks.push(CheckItem {
                    name,
                    outcome,
                    detail,
                });
            }

            Document::Handoff(HandoffDoc {
                id,
                version,
                comment: None,
                task,
                status,
                facts,
                decisions,
                blockers,
                files,
                checks,
            })
        }
        SchemaKind::PeerHandoffV1 => {
            let id = reader.read_str()?;
            let from_session = reader.read_str()?;
            let to_session = reader.read_str()?;
            let st_code = reader.read_u8()?;
            let status =
                PeerHandoffStatus::from_wire_code(st_code).ok_or(WireError::InvalidTag {
                    kind: "peer_handoff_status",
                    code: st_code,
                })?;

            let af_len = reader.read_uvarint()? as usize;
            let mut active_facts = Vec::with_capacity(af_len.min(32));
            for _ in 0..af_len {
                let key = reader.read_str()?;
                let value = reader.read_scalar()?;
                let source = reader.read_str()?;
                active_facts.push(ActiveFactItem { key, value, source });
            }

            let sc_len = reader.read_uvarint()? as usize;
            let mut superseded_claims = Vec::with_capacity(sc_len.min(32));
            for _ in 0..sc_len {
                let flags = reader.read_u8()?;
                let disp = ClaimDisposition::from_wire_code(flags & 0x0F).ok_or(
                    WireError::InvalidTag {
                        kind: "claim_disposition",
                        code: flags & 0x0F,
                    },
                )?;
                let has_rep = ((flags >> 4) & 0x01) == 1;
                let key = reader.read_str()?;
                let value = reader.read_scalar()?;
                let reason = reader.read_str()?;
                let replaced_by = if has_rep {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                superseded_claims.push(SupersededClaimItem {
                    key,
                    value,
                    disposition: disp,
                    reason,
                    replaced_by,
                });
            }

            let dec_len = reader.read_uvarint()? as usize;
            let mut decisions = Vec::with_capacity(dec_len.min(16));
            for _ in 0..dec_len {
                let st_c = reader.read_u8()?;
                let d_status =
                    PeerDecisionStatus::from_wire_code(st_c).ok_or(WireError::InvalidTag {
                        kind: "peer_decision_status",
                        code: st_c,
                    })?;
                let did = reader.read_str()?;
                let summary = reader.read_str()?;
                let rationale = reader.read_str()?;
                decisions.push(PeerDecisionItem {
                    id: did,
                    summary,
                    status: d_status,
                    rationale,
                });
            }

            let blk_len = reader.read_uvarint()? as usize;
            let mut open_blockers = Vec::with_capacity(blk_len.min(16));
            for _ in 0..blk_len {
                let flags = reader.read_u8()?;
                if (flags & !0x03) != 0 {
                    return Err(WireError::InvalidTag {
                        kind: "peer_blocker_flags",
                        code: flags,
                    });
                }
                let resolved = (flags & 0x01) == 1;
                let has_owner = ((flags >> 1) & 0x01) == 1;
                let bid = reader.read_str()?;
                let summary = reader.read_str()?;
                let owner = if has_owner {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                open_blockers.push(PeerBlockerItem {
                    id: bid,
                    summary,
                    resolved,
                    owner,
                });
            }

            let vf_len = reader.read_uvarint()? as usize;
            let mut verified_files = Vec::with_capacity(vf_len.min(32));
            for _ in 0..vf_len {
                let flags = reader.read_u8()?;
                let has_sha = (flags & 0x01) == 1;
                let has_cs = (flags & 0x04) != 0;
                let check_status = if has_cs {
                    let cs_code = (flags >> 4) & 0x0F;
                    Some(
                        FileCheckStatus::from_wire_code(cs_code).ok_or(WireError::InvalidTag {
                            kind: "file_check_status",
                            code: cs_code,
                        })?,
                    )
                } else {
                    None
                };
                let path = reader.read_str()?;
                let sha256_prefix = if has_sha {
                    Some(reader.read_str()?)
                } else {
                    None
                };
                verified_files.push(VerifiedFileItem {
                    path,
                    sha256_prefix,
                    check_status,
                });
            }

            let na_len = reader.read_uvarint()? as usize;
            let mut next_actions = Vec::with_capacity(na_len.min(12));
            for _ in 0..na_len {
                next_actions.push(reader.read_str()?);
            }

            Document::PeerHandoff(PeerHandoffDoc {
                id,
                comment: None,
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
        SchemaKind::ToolPolicyV1 => {
            let id = reader.read_str()?;
            let subject = reader.read_str()?;
            let ov_code = reader.read_u8()?;
            let on_violation =
                OnViolation::from_wire_code(ov_code).ok_or(WireError::InvalidTag {
                    kind: "on_violation",
                    code: ov_code,
                })?;
            let max_steps = reader.read_uvarint()? as u32;
            let max_tokens = reader.read_uvarint()? as u32;
            let rate_per_min = reader.read_uvarint()? as u32;

            let hosts_len = reader.read_uvarint()? as usize;
            let mut allow_hosts = Vec::with_capacity(hosts_len.min(32));
            for _ in 0..hosts_len {
                allow_hosts.push(reader.read_str()?);
            }
            let paths_len = reader.read_uvarint()? as usize;
            let mut allow_paths = Vec::with_capacity(paths_len.min(32));
            for _ in 0..paths_len {
                allow_paths.push(reader.read_str()?);
            }
            let cmds_len = reader.read_uvarint()? as usize;
            let mut allow_commands = Vec::with_capacity(cmds_len.min(32));
            for _ in 0..cmds_len {
                allow_commands.push(reader.read_str()?);
            }
            let filters_len = reader.read_uvarint()? as usize;
            let mut audit_filters = Vec::with_capacity(filters_len.min(16));
            for _ in 0..filters_len {
                audit_filters.push(reader.read_leaf()?);
            }

            Document::ToolPolicy(ToolPolicyDoc {
                id,
                description: None,
                comment: None,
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
    };

    if reader.pos != reader.buf.len() {
        return Err(WireError::TrailingPayloadBytes(reader.buf.len() - reader.pos));
    }

    Ok(doc)
}

// ---------- SIG v7 compact text-packet projection (for LLM peer contexts) ----------

fn leaf_to_sig(p: &LeafPredicate) -> Value {
    let mut row = vec![
        Value::String(p.read.to_string()),
        Value::String(p.op.sig_short().into()),
    ];
    if let Some(ref v) = p.value {
        row.push(v.to_json());
    }
    Value::Array(row)
}

fn leaf_from_sig(v: &Value) -> Result<LeafPredicate, WireError> {
    let arr = v
        .as_array()
        .ok_or_else(|| WireError::InvalidSigText("predicate row must be array".into()))?;
    if arr.len() < 2 || arr.len() > 3 {
        return Err(WireError::InvalidSigText("predicate row length must be 2 or 3".into()));
    }
    let read_s = arr[0]
        .as_str()
        .ok_or_else(|| WireError::InvalidSigText("predicate read must be string".into()))?;
    let read = parse_read(read_s, "/sig").map_err(|d| WireError::InvalidReadPath(d.message))?;
    let op_s = arr[1]
        .as_str()
        .ok_or_else(|| WireError::InvalidSigText("predicate op must be string".into()))?;
    let op = PredicateOp::from_sig_short(op_s)
        .ok_or_else(|| WireError::InvalidSigText(format!("unknown predicate op `{op_s}`")))?;
    let value = if arr.len() == 3 {
        match &arr[2] {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Scalar::from_json(item).ok_or_else(|| {
                        WireError::InvalidSigText("invalid scalar in list".into())
                    })?);
                }
                Some(PredicateValue::List(out))
            }
            other => Some(PredicateValue::Scalar(Scalar::from_json(other).ok_or_else(
                || WireError::InvalidSigText("invalid scalar value".into()),
            )?)),
        }
    } else {
        None
    };
    Ok(LeafPredicate { read, op, value })
}

/// Encode a canonical document as a `SIG` v7 positional compact JSON-array packet `[7, kind, body]`.
///
/// Designed for harness-to-harness LLM context injection (lossless round-trip via `decode_sig_text`).
pub fn encode_sig_text(doc: &Document) -> Value {
    let norm = normalize_document(doc);
    match norm {
        Document::WakeGate(w) => {
            let mut when_rows = vec![leaf_to_sig(&w.when.primary)];
            for p in &w.when.and {
                when_rows.push(leaf_to_sig(p));
            }
            let ext_rows: Vec<Value> = w
                .extract
                .iter()
                .map(|e| {
                    let mut row = vec![
                        Value::String(e.alias.clone()),
                        Value::String(e.read.to_string()),
                    ];
                    if let Some(ref d) = e.default {
                        row.push(d.to_json());
                    }
                    Value::Array(row)
                })
                .collect();
            let mut emit_row = vec![
                Value::String(w.emit.action.sig_short().into()),
                Value::String(w.emit.severity.sig_short().into()),
            ];
            if w.emit.channel.is_some() || !w.emit.tags.is_empty() {
                emit_row.push(
                    w.emit
                        .channel
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                );
            }
            if !w.emit.tags.is_empty() {
                emit_row.push(Value::Array(
                    w.emit.tags.iter().cloned().map(Value::String).collect(),
                ));
            }
            Value::Array(vec![
                Value::Number(Number::from(SIG_TEXT_VERSION)),
                Value::String("wg".into()),
                Value::Array(vec![
                    Value::String(w.id),
                    Value::from(w.version),
                    Value::String(w.event_source.sig_short().into()),
                    Value::from(w.quiet_window_s),
                    Value::Array(when_rows),
                    Value::Array(ext_rows),
                    Value::Array(emit_row),
                ]),
            ])
        }
        Document::Handoff(h) => {
            let task = Value::Array(vec![
                Value::String(h.task.id),
                Value::String(h.task.title),
                Value::String(h.task.from_agent),
                Value::String(h.task.to_agent),
                Value::String(h.task.next_action),
            ]);
            let facts: Vec<Value> = h
                .facts
                .iter()
                .map(|f| {
                    let mut row = vec![Value::String(f.key.clone()), f.value.to_json()];
                    if f.status != FactStatus::Active || f.supersedes.is_some() {
                        row.push(Value::String(f.status.sig_short().into()));
                    }
                    if let Some(ref sup) = f.supersedes {
                        row.push(Value::String(sup.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let decisions: Vec<Value> = h
                .decisions
                .iter()
                .map(|d| {
                    let mut row = vec![
                        Value::String(d.id.clone()),
                        Value::String(d.status.sig_short().into()),
                        Value::String(d.summary.clone()),
                    ];
                    if let Some(ref r) = d.rationale {
                        row.push(Value::String(r.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let blockers: Vec<Value> = h
                .blockers
                .iter()
                .map(|b| {
                    let mut row = vec![
                        Value::String(b.id.clone()),
                        Value::String(b.severity.sig_short().into()),
                        Value::from(u8::from(b.resolved)),
                        Value::String(b.summary.clone()),
                    ];
                    if let Some(ref o) = b.owner {
                        row.push(Value::String(o.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let files: Vec<Value> = h
                .files
                .iter()
                .map(|f| {
                    let mut row = vec![
                        Value::String(f.action.sig_short().into()),
                        Value::String(f.path.clone()),
                    ];
                    if let Some(ref d) = f.digest {
                        row.push(Value::String(d.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let checks: Vec<Value> = h
                .checks
                .iter()
                .map(|c| {
                    let mut row = vec![
                        Value::String(c.outcome.sig_short().into()),
                        Value::String(c.name.clone()),
                    ];
                    if let Some(ref d) = c.detail {
                        row.push(Value::String(d.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            Value::Array(vec![
                Value::Number(Number::from(SIG_TEXT_VERSION)),
                Value::String("ho".into()),
                Value::Array(vec![
                    Value::String(h.id),
                    Value::from(h.version),
                    Value::String(h.status.sig_short().into()),
                    task,
                    Value::Array(facts),
                    Value::Array(decisions),
                    Value::Array(blockers),
                    Value::Array(files),
                    Value::Array(checks),
                ]),
            ])
        }
        Document::PeerHandoff(p) => {
            let active_facts: Vec<Value> = p
                .active_facts
                .iter()
                .map(|f| {
                    Value::Array(vec![
                        Value::String(f.key.clone()),
                        f.value.to_json(),
                        Value::String(f.source.clone()),
                    ])
                })
                .collect();
            let superseded_claims: Vec<Value> = p
                .superseded_claims
                .iter()
                .map(|c| {
                    let mut row = vec![
                        Value::String(c.key.clone()),
                        c.value.to_json(),
                        Value::String(c.disposition.sig_short().into()),
                        Value::String(c.reason.clone()),
                    ];
                    if let Some(ref rep) = c.replaced_by {
                        row.push(Value::String(rep.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let decisions: Vec<Value> = p
                .decisions
                .iter()
                .map(|d| {
                    Value::Array(vec![
                        Value::String(d.id.clone()),
                        Value::String(d.status.sig_short().into()),
                        Value::String(d.summary.clone()),
                        Value::String(d.rationale.clone()),
                    ])
                })
                .collect();
            let open_blockers: Vec<Value> = p
                .open_blockers
                .iter()
                .map(|b| {
                    let mut row = vec![
                        Value::String(b.id.clone()),
                        Value::from(u8::from(b.resolved)),
                        Value::String(b.summary.clone()),
                    ];
                    if let Some(ref own) = b.owner {
                        row.push(Value::String(own.clone()));
                    }
                    Value::Array(row)
                })
                .collect();
            let verified_files: Vec<Value> = p
                .verified_files
                .iter()
                .map(|f| {
                    let mut row = vec![Value::String(f.path.clone())];
                    match (&f.sha256_prefix, f.check_status) {
                        (Some(sha), Some(cs)) => {
                            row.push(Value::String(sha.clone()));
                            row.push(Value::String(cs.sig_short().into()));
                        }
                        (Some(sha), None) => {
                            row.push(Value::String(sha.clone()));
                        }
                        (None, Some(cs)) => {
                            row.push(Value::Null);
                            row.push(Value::String(cs.sig_short().into()));
                        }
                        (None, None) => {}
                    }
                    Value::Array(row)
                })
                .collect();
            let next_actions: Vec<Value> = p
                .next_actions
                .iter()
                .cloned()
                .map(Value::String)
                .collect();

            Value::Array(vec![
                Value::Number(Number::from(SIG_TEXT_VERSION)),
                Value::String("ph".into()),
                Value::Array(vec![
                    Value::String(p.id),
                    Value::String(p.from_session),
                    Value::String(p.to_session),
                    Value::String(p.status.sig_short().into()),
                    Value::Array(active_facts),
                    Value::Array(superseded_claims),
                    Value::Array(decisions),
                    Value::Array(open_blockers),
                    Value::Array(verified_files),
                    Value::Array(next_actions),
                ]),
            ])
        }
        Document::ToolPolicy(t) => {
            let filters: Vec<Value> = t.audit_filters.iter().map(leaf_to_sig).collect();
            Value::Array(vec![
                Value::Number(Number::from(SIG_TEXT_VERSION)),
                Value::String("tp".into()),
                Value::Array(vec![
                    Value::String(t.id),
                    Value::String(t.subject),
                    Value::Array(t.allow_hosts.into_iter().map(Value::String).collect()),
                    Value::Array(t.allow_paths.into_iter().map(Value::String).collect()),
                    Value::Array(t.allow_commands.into_iter().map(Value::String).collect()),
                    Value::from(t.max_steps),
                    Value::from(t.max_tokens),
                    Value::from(t.rate_per_min),
                    Value::Array(filters),
                    Value::String(t.on_violation.sig_short().into()),
                ]),
            ])
        }
    }
}

/// Losslessly decode a `SIG` v7 compact text packet back into a typed canonical `Document`.
pub fn decode_sig_text(packet: &Value) -> Result<Document, WireError> {
    let arr = packet
        .as_array()
        .ok_or_else(|| WireError::InvalidSigText("packet must be a 3-element array".into()))?;
    if arr.len() != 3 {
        return Err(WireError::InvalidSigText("packet must have exactly 3 elements".into()));
    }
    let ver = arr[0]
        .as_i64()
        .ok_or_else(|| WireError::InvalidSigText("packet version must be integer 7".into()))?;
    if ver != SIG_TEXT_VERSION {
        return Err(WireError::InvalidSigText(format!(
            "unsupported SIG text version {ver} (expected {SIG_TEXT_VERSION})"
        )));
    }
    let kind = arr[1]
        .as_str()
        .ok_or_else(|| WireError::InvalidSigText("packet kind must be string".into()))?;
    let body = arr[2]
        .as_array()
        .ok_or_else(|| WireError::InvalidSigText("packet body must be array".into()))?;

    match kind {
        "wg" => {
            if body.len() != 7 {
                return Err(WireError::InvalidSigText("wg body must have 7 elements".into()));
            }
            let id = body[0]
                .as_str()
                .ok_or_else(|| WireError::InvalidSigText("wg id must be string".into()))?
                .to_string();
            let version = body[1]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("wg version must be int".into()))?
                as u32;
            let src_s = body[2]
                .as_str()
                .ok_or_else(|| WireError::InvalidSigText("wg source must be string".into()))?;
            let event_source = EventSource::from_sig_short(src_s)
                .ok_or_else(|| WireError::InvalidSigText(format!("unknown source `{src_s}`")))?;
            let quiet_window_s = body[3]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("wg quiet_window_s must be int".into()))?
                as u32;
            let when_rows = body[4]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("wg when must be array".into()))?;
            if when_rows.is_empty() {
                return Err(WireError::InvalidSigText("wg when cannot be empty".into()));
            }
            let primary = leaf_from_sig(&when_rows[0])?;
            let mut and = Vec::new();
            for row in &when_rows[1..] {
                and.push(leaf_from_sig(row)?);
            }
            let ext_arr = body[5]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("wg extract must be array".into()))?;
            let mut extract = Vec::with_capacity(ext_arr.len());
            for row in ext_arr {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("extract row must be array".into()))?;
                if r.len() < 2 || r.len() > 3 {
                    return Err(WireError::InvalidSigText("extract row length 2..=3".into()));
                }
                let alias = r[0]
                    .as_str()
                    .ok_or_else(|| WireError::InvalidSigText("extract alias string".into()))?
                    .to_string();
                let read = parse_read(
                    r[1].as_str()
                        .ok_or_else(|| WireError::InvalidSigText("extract read string".into()))?,
                    "/sig",
                )
                .map_err(|d| WireError::InvalidReadPath(d.message))?;
                let default = if r.len() == 3 {
                    Some(Scalar::from_json(&r[2]).ok_or_else(|| {
                        WireError::InvalidSigText("extract default scalar".into())
                    })?)
                } else {
                    None
                };
                extract.push(ExtractItem {
                    alias,
                    read,
                    default,
                });
            }
            let emit_arr = body[6]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("wg emit must be array".into()))?;
            if emit_arr.len() < 2 || emit_arr.len() > 4 {
                return Err(WireError::InvalidSigText("wg emit length 2..=4".into()));
            }
            let action = EmitAction::from_sig_short(
                emit_arr[0]
                    .as_str()
                    .ok_or_else(|| WireError::InvalidSigText("emit action string".into()))?,
            )
            .ok_or_else(|| WireError::InvalidSigText("unknown emit action".into()))?;
            let severity = Severity::from_sig_short(
                emit_arr[1]
                    .as_str()
                    .ok_or_else(|| WireError::InvalidSigText("emit severity string".into()))?,
            )
            .ok_or_else(|| WireError::InvalidSigText("unknown severity".into()))?;
            let channel = if emit_arr.len() >= 3 && !emit_arr[2].is_null() {
                Some(
                    emit_arr[2]
                        .as_str()
                        .ok_or_else(|| WireError::InvalidSigText("emit channel string".into()))?
                        .to_string(),
                )
            } else {
                None
            };
            let tags = if emit_arr.len() == 4 {
                emit_arr[3]
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("emit tags array".into()))?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(String::from)
                            .ok_or_else(|| WireError::InvalidSigText("tag string".into()))
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                Vec::new()
            };
            Ok(Document::WakeGate(WakeGateDoc {
                id,
                version,
                description: None,
                comment: None,
                event_source,
                when: WhenClause { primary, and },
                quiet_window_s,
                extract,
                emit: EmitSpec {
                    action,
                    severity,
                    channel,
                    tags,
                },
            }))
        }
        "ho" => {
            if body.len() != 9 {
                return Err(WireError::InvalidSigText("ho body must have 9 elements".into()));
            }
            let id = body[0]
                .as_str()
                .ok_or_else(|| WireError::InvalidSigText("ho id string".into()))?
                .to_string();
            let version = body[1]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("ho version int".into()))?
                as u32;
            let status = HandoffStatus::from_sig_short(
                body[2]
                    .as_str()
                    .ok_or_else(|| WireError::InvalidSigText("ho status string".into()))?,
            )
            .ok_or_else(|| WireError::InvalidSigText("unknown handoff status".into()))?;

            let t = body[3]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho task array".into()))?;
            if t.len() != 5 {
                return Err(WireError::InvalidSigText("ho task must have 5 strings".into()));
            }
            let str_at = |arr: &[Value], i: usize| -> Result<String, WireError> {
                arr[i]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| WireError::InvalidSigText(format!("expected string at index {i}")))
            };
            let task = TaskSpec {
                id: str_at(t, 0)?,
                title: str_at(t, 1)?,
                from_agent: str_at(t, 2)?,
                to_agent: str_at(t, 3)?,
                next_action: str_at(t, 4)?,
            };

            let mut facts = Vec::new();
            for row in body[4]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho facts array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("fact row array".into()))?;
                if r.len() < 2 || r.len() > 4 {
                    return Err(WireError::InvalidSigText("fact row len 2..=4".into()));
                }
                let key = str_at(r, 0)?;
                let value = Scalar::from_json(&r[1])
                    .ok_or_else(|| WireError::InvalidSigText("fact value scalar".into()))?;
                let f_status = if r.len() >= 3 {
                    FactStatus::from_sig_short(&str_at(r, 2)?)
                        .ok_or_else(|| WireError::InvalidSigText("invalid fact status".into()))?
                } else {
                    FactStatus::Active
                };
                let supersedes = if r.len() == 4 {
                    Some(str_at(r, 3)?)
                } else {
                    None
                };
                facts.push(FactItem {
                    key,
                    value,
                    status: f_status,
                    supersedes,
                });
            }

            let mut decisions = Vec::new();
            for row in body[5]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho decisions array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("decision row array".into()))?;
                if r.len() < 3 || r.len() > 4 {
                    return Err(WireError::InvalidSigText("decision row len 3..=4".into()));
                }
                let did = str_at(r, 0)?;
                let d_status = DecisionStatus::from_sig_short(&str_at(r, 1)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid decision status".into()))?;
                let summary = str_at(r, 2)?;
                let rationale = if r.len() == 4 {
                    Some(str_at(r, 3)?)
                } else {
                    None
                };
                decisions.push(DecisionItem {
                    id: did,
                    summary,
                    status: d_status,
                    rationale,
                });
            }

            let mut blockers = Vec::new();
            for row in body[6]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho blockers array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("blocker row array".into()))?;
                if r.len() < 4 || r.len() > 5 {
                    return Err(WireError::InvalidSigText("blocker row len 4..=5".into()));
                }
                let bid = str_at(r, 0)?;
                let severity = Severity::from_sig_short(&str_at(r, 1)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid blocker severity".into()))?;
                let resolved = match r[2].as_u64() {
                    Some(0) => false,
                    Some(1) => true,
                    _ => {
                        return Err(WireError::InvalidSigText(
                            "blocker resolved must be 0 or 1".into(),
                        ))
                    }
                };
                let summary = str_at(r, 3)?;
                let owner = if r.len() == 5 {
                    Some(str_at(r, 4)?)
                } else {
                    None
                };
                blockers.push(BlockerItem {
                    id: bid,
                    summary,
                    severity,
                    owner,
                    resolved,
                });
            }

            let mut files = Vec::new();
            for row in body[7]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho files array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("file row array".into()))?;
                if r.len() < 2 || r.len() > 3 {
                    return Err(WireError::InvalidSigText("file row len 2..=3".into()));
                }
                let action = FileAction::from_sig_short(&str_at(r, 0)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid file action".into()))?;
                let path = str_at(r, 1)?;
                let digest = if r.len() == 3 {
                    Some(str_at(r, 2)?)
                } else {
                    None
                };
                files.push(FileItem {
                    path,
                    action,
                    digest,
                });
            }

            let mut checks = Vec::new();
            for row in body[8]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ho checks array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("check row array".into()))?;
                if r.len() < 2 || r.len() > 3 {
                    return Err(WireError::InvalidSigText("check row len 2..=3".into()));
                }
                let outcome = CheckOutcomeKind::from_sig_short(&str_at(r, 0)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid check outcome".into()))?;
                let name = str_at(r, 1)?;
                let detail = if r.len() == 3 {
                    Some(str_at(r, 2)?)
                } else {
                    None
                };
                checks.push(CheckItem {
                    name,
                    outcome,
                    detail,
                });
            }

            Ok(Document::Handoff(HandoffDoc {
                id,
                version,
                comment: None,
                task,
                status,
                facts,
                decisions,
                blockers,
                files,
                checks,
            }))
        }
        "ph" => {
            if body.len() != 10 {
                return Err(WireError::InvalidSigText("ph body must have 10 elements".into()));
            }
            let str_at = |arr: &[Value], i: usize| -> Result<String, WireError> {
                arr[i]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| WireError::InvalidSigText(format!("expected string at index {i}")))
            };
            let id = str_at(body, 0)?;
            let from_session = str_at(body, 1)?;
            let to_session = str_at(body, 2)?;
            let status = PeerHandoffStatus::from_sig_short(&str_at(body, 3)?)
                .ok_or_else(|| WireError::InvalidSigText("unknown peer-handoff status".into()))?;

            let mut active_facts = Vec::new();
            for row in body[4]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph active_facts array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("active_fact row array".into()))?;
                if r.len() != 3 {
                    return Err(WireError::InvalidSigText("active_fact row len 3".into()));
                }
                let key = str_at(r, 0)?;
                let value = Scalar::from_json(&r[1])
                    .ok_or_else(|| WireError::InvalidSigText("active_fact scalar".into()))?;
                let source = str_at(r, 2)?;
                active_facts.push(ActiveFactItem { key, value, source });
            }

            let mut superseded_claims = Vec::new();
            for row in body[5]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph superseded_claims array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("superseded_claim row array".into()))?;
                if r.len() < 4 || r.len() > 5 {
                    return Err(WireError::InvalidSigText("superseded_claim row len 4..=5".into()));
                }
                let key = str_at(r, 0)?;
                let value = Scalar::from_json(&r[1])
                    .ok_or_else(|| WireError::InvalidSigText("superseded_claim scalar".into()))?;
                let disposition = ClaimDisposition::from_sig_short(&str_at(r, 2)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid claim disposition".into()))?;
                let reason = str_at(r, 3)?;
                let replaced_by = if r.len() == 5 {
                    Some(str_at(r, 4)?)
                } else {
                    None
                };
                superseded_claims.push(SupersededClaimItem {
                    key,
                    value,
                    disposition,
                    reason,
                    replaced_by,
                });
            }

            let mut decisions = Vec::new();
            for row in body[6]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph decisions array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("decision row array".into()))?;
                if r.len() != 4 {
                    return Err(WireError::InvalidSigText("decision row len 4".into()));
                }
                let did = str_at(r, 0)?;
                let d_status = PeerDecisionStatus::from_sig_short(&str_at(r, 1)?)
                    .ok_or_else(|| WireError::InvalidSigText("invalid decision status".into()))?;
                let summary = str_at(r, 2)?;
                let rationale = str_at(r, 3)?;
                decisions.push(PeerDecisionItem {
                    id: did,
                    summary,
                    status: d_status,
                    rationale,
                });
            }

            let mut open_blockers = Vec::new();
            for row in body[7]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph open_blockers array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("blocker row array".into()))?;
                if r.len() < 3 || r.len() > 4 {
                    return Err(WireError::InvalidSigText("blocker row len 3..=4".into()));
                }
                let bid = str_at(r, 0)?;
                let resolved = match r[1].as_u64() {
                    Some(0) => false,
                    Some(1) => true,
                    _ => {
                        return Err(WireError::InvalidSigText(
                            "blocker resolved must be 0 or 1".into(),
                        ))
                    }
                };
                let summary = str_at(r, 2)?;
                let owner = if r.len() == 4 {
                    Some(str_at(r, 3)?)
                } else {
                    None
                };
                open_blockers.push(PeerBlockerItem {
                    id: bid,
                    summary,
                    resolved,
                    owner,
                });
            }

            let mut verified_files = Vec::new();
            for row in body[8]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph verified_files array".into()))?
            {
                let r = row
                    .as_array()
                    .ok_or_else(|| WireError::InvalidSigText("verified_file row array".into()))?;
                if r.len() < 2 || r.len() > 3 {
                    return Err(WireError::InvalidSigText("verified_file row len 2..=3".into()));
                }
                let path = str_at(r, 0)?;
                let sha256_prefix = if r[1].is_null() {
                    None
                } else {
                    Some(str_at(r, 1)?)
                };
                let check_status = if r.len() == 3 && !r[2].is_null() {
                    Some(
                        FileCheckStatus::from_sig_short(&str_at(r, 2)?)
                            .ok_or_else(|| WireError::InvalidSigText("invalid check_status".into()))?,
                    )
                } else {
                    None
                };
                verified_files.push(VerifiedFileItem {
                    path,
                    sha256_prefix,
                    check_status,
                });
            }

            let next_actions = body[9]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("ph next_actions array".into()))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .ok_or_else(|| WireError::InvalidSigText("next_action string".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;

            Ok(Document::PeerHandoff(PeerHandoffDoc {
                id,
                comment: None,
                from_session,
                to_session,
                status,
                active_facts,
                superseded_claims,
                decisions,
                open_blockers,
                verified_files,
                next_actions,
            }))
        }
        "tp" => {
            if body.len() != 10 {
                return Err(WireError::InvalidSigText("tp body must have 10 elements".into()));
            }
            let str_at = |arr: &[Value], i: usize| -> Result<String, WireError> {
                arr[i]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| WireError::InvalidSigText(format!("expected string at index {i}")))
            };
            let str_vec = |v: &Value, label: &str| -> Result<Vec<String>, WireError> {
                v.as_array()
                    .ok_or_else(|| WireError::InvalidSigText(format!("tp {label} array")))?
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(String::from)
                            .ok_or_else(|| WireError::InvalidSigText(format!("tp {label} string")))
                    })
                    .collect()
            };
            let id = str_at(body, 0)?;
            let subject = str_at(body, 1)?;
            let allow_hosts = str_vec(&body[2], "allow_hosts")?;
            let allow_paths = str_vec(&body[3], "allow_paths")?;
            let allow_commands = str_vec(&body[4], "allow_commands")?;
            let max_steps = body[5]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("tp max_steps int".into()))?
                as u32;
            let max_tokens = body[6]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("tp max_tokens int".into()))?
                as u32;
            let rate_per_min = body[7]
                .as_u64()
                .ok_or_else(|| WireError::InvalidSigText("tp rate_per_min int".into()))?
                as u32;
            let mut audit_filters = Vec::new();
            for row in body[8]
                .as_array()
                .ok_or_else(|| WireError::InvalidSigText("tp audit_filters array".into()))?
            {
                audit_filters.push(leaf_from_sig(row)?);
            }
            let on_violation = OnViolation::from_sig_short(&str_at(body, 9)?)
                .ok_or_else(|| WireError::InvalidSigText("invalid on_violation".into()))?;

            Ok(Document::ToolPolicy(ToolPolicyDoc {
                id,
                description: None,
                comment: None,
                subject,
                allow_hosts,
                allow_paths,
                allow_commands,
                max_steps,
                max_tokens,
                rate_per_min,
                audit_filters,
                on_violation,
            }))
        }
        other => Err(WireError::InvalidSigText(format!("unknown SIG kind `{other}`"))),
    }
}
