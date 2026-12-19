use crate::model::{
    ClaimDisposition, Document, FactStatus, HandoffDoc, LeafPredicate, PeerHandoffDoc,
    PredicateValue, ToolPolicyDoc, WakeGateDoc,
};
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
        Document::PeerHandoff(p) => render_peer_handoff(&p, short_digest),
        Document::ToolPolicy(t) => render_tool_policy(&t, short_digest),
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

fn render_peer_handoff(p: &PeerHandoffDoc, short_digest: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Peer Handoff: `{}`", p.id);
    let _ = writeln!(
        out,
        "- Schema: `peer-handoff/v1` | Digest: `{short_digest}` | Status: `{}`",
        p.status.as_str()
    );
    let _ = writeln!(
        out,
        "- Route: `{}` -> `{}`",
        p.from_session, p.to_session
    );

    let _ = writeln!(out, "\n## Active Facts");
    for f in &p.active_facts {
        let _ = writeln!(
            out,
            "- [ACTIVE] `{}` = {} (source: `{}`)",
            f.key,
            f.value.display_compact(),
            f.source
        );
    }

    let _ = writeln!(out, "\n## Superseded / Refuted Claims");
    if p.superseded_claims.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for c in &p.superseded_claims {
            let badge = match c.disposition {
                ClaimDisposition::Superseded => "SUPERSEDED",
                ClaimDisposition::Refuted => "REFUTED",
            };
            match &c.replaced_by {
                Some(rep) => {
                    let _ = writeln!(
                        out,
                        "- [{}] `{}` = {} (replaced by `{}`) — Reason: {}",
                        badge,
                        c.key,
                        c.value.display_compact(),
                        rep,
                        c.reason
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- [{}] `{}` = {} — Reason: {}",
                        badge,
                        c.key,
                        c.value.display_compact(),
                        c.reason
                    );
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Decisions");
    if p.decisions.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for d in &p.decisions {
            let _ = writeln!(
                out,
                "- `{}` [{}]: {} — Rationale: {}",
                d.id,
                d.status.as_str().to_uppercase(),
                d.summary,
                d.rationale
            );
        }
    }

    let _ = writeln!(out, "\n## Blockers");
    if p.open_blockers.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for b in &p.open_blockers {
            let state = if b.resolved { "RESOLVED" } else { "OPEN" };
            match &b.owner {
                Some(owner) => {
                    let _ = writeln!(
                        out,
                        "- `{}` [{}] (owner: `{}`): {}",
                        b.id, state, owner, b.summary
                    );
                }
                None => {
                    let _ = writeln!(out, "- `{}` [{}]: {}", b.id, state, b.summary);
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Verified Files");
    if p.verified_files.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for f in &p.verified_files {
            match (&f.sha256_prefix, f.check_status) {
                (Some(sha), Some(cs)) => {
                    let _ = writeln!(
                        out,
                        "- `{}` (check: `{}`, sha256: `{}`)",
                        f.path,
                        cs.as_str(),
                        sha
                    );
                }
                (Some(sha), None) => {
                    let _ = writeln!(out, "- `{}` (sha256: `{}`)", f.path, sha);
                }
                (None, Some(cs)) => {
                    let _ = writeln!(out, "- `{}` (check: `{}`)", f.path, cs.as_str());
                }
                (None, None) => {
                    let _ = writeln!(out, "- `{}`", f.path);
                }
            }
        }
    }

    let _ = writeln!(out, "\n## Next Actions");
    if p.next_actions.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for (idx, act) in p.next_actions.iter().enumerate() {
            let _ = writeln!(out, "{}. {}", idx + 1, act);
        }
    }
    out
}

fn render_tool_policy(t: &ToolPolicyDoc, short_digest: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Tool Policy: `{}`", t.id);
    let _ = writeln!(
        out,
        "- Schema: `tool-policy/v1` | Digest: `{short_digest}` | Subject: `{}` | On violation: `{}`",
        t.subject,
        t.on_violation.as_str()
    );
    let _ = writeln!(
        out,
        "- Budgets: `max_steps={}`, `max_tokens={}`, `rate_per_min={}`",
        t.max_steps, t.max_tokens, t.rate_per_min
    );

    let _ = writeln!(out, "\n## Allow Hosts");
    if t.allow_hosts.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for h in &t.allow_hosts {
            let _ = writeln!(out, "- `{h}`");
        }
    }

    let _ = writeln!(out, "\n## Allow Paths");
    if t.allow_paths.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for p in &t.allow_paths {
            let _ = writeln!(out, "- `{p}`");
        }
    }

    let _ = writeln!(out, "\n## Allow Commands");
    if t.allow_commands.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for c in &t.allow_commands {
            let _ = writeln!(out, "- `{c}`");
        }
    }

    let _ = writeln!(out, "\n## Audit Filters");
    if t.audit_filters.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for pred in &t.audit_filters {
            let _ = writeln!(out, "- {}", format_predicate(pred));
        }
    }
    out
}
