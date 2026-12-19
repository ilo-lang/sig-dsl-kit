use crate::model::{Document, FactStatus, HandoffDoc, LeafPredicate, PredicateValue, WakeGateDoc};
use crate::normalize::{content_digest, normalize_document};
use crate::wire::{decode_wire, WireError};
use std::fmt::Write;

/// Reconstruct a deterministic, lossless human-readable Markdown projection directly from binary wire bytes.
pub fn render_human_from_wire(wire_bytes: &[u8]) -> Result<String, WireError> {
    let doc = decode_wire(wire_bytes)?;
    Ok(render_human(&doc))
}

/// Render a deterministic, lossless human-readable Markdown projection of a canonical `Document`.
pub fn render_human(doc: &Document) -> String {
    let norm = normalize_document(doc);
    let digest = content_digest(&norm);
    let short_digest = &digest[..12];
    match norm {
        Document::WakeGate(w) => render_wake_gate(&w, short_digest),
        Document::Handoff(h) => render_handoff(&h, short_digest),
    }
}

fn format_predicate(p: &LeafPredicate) -> String {
    match &p.value {
        None => format!("`{}` {}", p.read, p.op.as_str()),
        Some(PredicateValue::Scalar(s)) => {
            format!("`{}` {} {}", p.read, p.op.as_str(), s.display_compact())
        }
        Some(PredicateValue::List(items)) => {
            let joined = items
                .iter()
                .map(|s| s.display_compact())
                .collect::<Vec<_>>()
                .join(", ");
            format!("`{}` {} [{}]", p.read, p.op.as_str(), joined)
        }
    }
}

fn render_wake_gate(w: &WakeGateDoc, short_digest: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Wake-Gate Rule: `{}` (v{})", w.id, w.version);
    let _ = writeln!(
        out,
        "- Schema: `wake-gate/v1` | Digest: `{short_digest}` | Source: `{}` | Quiet window: `{}s`",
        w.event_source.as_str(),
        w.quiet_window_s
    );
    let _ = writeln!(out, "\n## Condition");
    let _ = writeln!(out, "- Primary: {}", format_predicate(&w.when.primary));
    for (idx, pred) in w.when.and.iter().enumerate() {
        let _ = writeln!(out, "- AND #{}: {}", idx + 1, format_predicate(pred));
    }

    let _ = writeln!(out, "\n## Extract");
    for e in &w.extract {
        match &e.default {
            Some(def) => {
                let _ = writeln!(
                    out,
                    "- `{}` <- `{}` (default: {})",
                    e.alias,
                    e.read,
                    def.display_compact()
                );
            }
            None => {
                let _ = writeln!(out, "- `{}` <- `{}`", e.alias, e.read);
            }
        }
    }

    let _ = writeln!(out, "\n## Emit");
    let _ = writeln!(
        out,
        "- Action: `{}` | Severity: `{}`",
        w.emit.action.as_str(),
        w.emit.severity.as_str()
    );
    if let Some(ref ch) = w.emit.channel {
        let _ = writeln!(out, "- Channel: `{ch}`");
    }
    if !w.emit.tags.is_empty() {
        let tags = w
            .emit
            .tags
            .iter()
            .map(|t| format!("`{t}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "- Tags: {tags}");
    }
    out
}

fn render_handoff(h: &HandoffDoc, short_digest: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Handoff: `{}` (v{})", h.id, h.version);
    let _ = writeln!(
        out,
        "- Schema: `handoff/v1` | Digest: `{short_digest}` | Status: `{}`",
        h.status.as_str()
    );
    let _ = writeln!(
        out,
        "- Task: `{}` — {}",
        h.task.id, h.task.title
    );
    let _ = writeln!(
        out,
        "- Route: `{}` -> `{}`",
        h.task.from_agent, h.task.to_agent
    );
    let _ = writeln!(out, "- Next action: {}", h.task.next_action);

    let _ = writeln!(out, "\n## Facts");
    for f in &h.facts {
        let badge = match f.status {
            FactStatus::Active => "ACTIVE",
            FactStatus::Superseded => "SUPERSEDED",
            FactStatus::Refuted => "REFUTED",
        };
        match &f.supersedes {
            Some(sup) => {
                let _ = writeln!(
                    out,
                    "- [{}] `{}` = {} (supersedes `{}`)",
                    badge,
                    f.key,
                    f.value.display_compact(),
                    sup
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "- [{}] `{}` = {}",
                    badge,
                    f.key,
                    f.value.display_compact()
                );
            }
        }
    }

    let _ = writeln!(out, "\n## Decisions");
    if h.decisions.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for d in &h.decisions {
            match &d.rationale {
                Some(rat) => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}]: {} — Rationale: {}",
                        d.id,
                        d.status.as_str().to_uppercase(),
                        d.summary,
                        rat
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}]: {}",
                        d.id,
                        d.status.as_str().to_uppercase(),
                        d.summary
                    );
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Blockers");
    if h.blockers.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for b in &h.blockers {
            let state = if b.resolved { "RESOLVED" } else { "OPEN" };
            match &b.owner {
                Some(owner) => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}, {}] (owner: `{}`): {}",
                        b.id,
                        state,
                        b.severity.as_str(),
                        owner,
                        b.summary
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}, {}]: {}",
                        b.id,
                        state,
                        b.severity.as_str(),
                        b.summary
                    );
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Files");
    if h.files.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for f in &h.files {
            match &f.digest {
                Some(dig) => {
                    let _ = writeln!(
                        out,
                        "- `{}` (`{}`, sha256:`{}`)",
                        f.path,
                        f.action.as_str(),
                        dig
                    );
                }
                None => {
                    let _ = writeln!(out, "- `{}` (`{}`)", f.path, f.action.as_str());
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Checks");
    if h.checks.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for c in &h.checks {
            match &c.detail {
                Some(det) => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}]: {}",
                        c.name,
                        c.outcome.as_str().to_uppercase(),
                        det
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}]",
                        c.name,
                        c.outcome.as_str().to_uppercase()
                    );
                }
            }
        }
    }
    out
}
