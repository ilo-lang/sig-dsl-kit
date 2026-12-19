#!/usr/bin/env python3
"""Live $0 Spark untrained-model benchmark for sig-dsl-kit.

Measures:
1. Schema & valid fixture `cl100k_base` token counts.
2. Zero-shot authoring across 10 realistic prompts (5 `wake-gate/v1` + 5 `handoff/v1`),
   with up to 2 retries driven exclusively by `sig-dsl check` structured JSON diagnostics.
   Strictly separates `reasoning_tokens` (thinking) from emitted completion tokens.
3. Wire byte sizes (`SDSL` binary wire vs canonical JSON vs raw JSON) and token compression
   (`SIG` v7 text / `render-human` / canonical JSON vs equivalent English prose handoffs).
4. Adversarial ambiguity check across 3 tricky handoffs with negation, superseding facts,
   rejected decisions, and mixed resolved/unresolved blockers (live receiver recovery
   comparing English prose vs SIG v7 compact text vs wire-derived `render-human`).

Hard guardrail: refuses any endpoint host outside local/Spark Tailnet hosts ($0 spend).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

import tiktoken

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "debug" / "sig-dsl"
DEFAULT_OUT = pathlib.Path("/Users/dan/code/future-of-agents/research/track3-sig-dsl-bench-2026-12-19.json")

ALLOWED_HOSTS = {
    "spark1.tail1af4ee.ts.net",
    "spark3.tail1af4ee.ts.net",
    "localhost",
    "127.0.0.1",
}

ENC = tiktoken.get_encoding("cl100k_base")


def tok_cl100k(text: str) -> int:
    return len(ENC.encode(text))


def assert_zero_spend_url(base_url: str) -> None:
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"REFUSED: endpoint host `{host}` is not an allowed $0 Spark/local host ({sorted(ALLOWED_HOSTS)})"
        )


def http_json(
    url: str, payload: dict[str, Any] | None = None, timeout: int = 120, retries: int = 2
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"} if data is not None else {},
            method="POST" if data is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    assert last_err is not None
    raise last_err


def check_models(base_url: str) -> list[str]:
    assert_zero_spend_url(base_url)
    body = http_json(f"{base_url.rstrip('/')}/models", payload=None, timeout=15)
    return [m["id"] for m in body.get("data", [])]


def chat_completion(
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = 4096,
    temperature: float = 0.0,
) -> dict[str, Any]:
    assert_zero_spend_url(base_url)
    t0 = time.monotonic()
    raw = http_json(
        f"{base_url.rstrip('/')}/chat/completions",
        payload={
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        },
        timeout=180,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

    choice = raw["choices"][0]
    msg = choice["message"]
    content = msg.get("content") or ""
    reasoning_content = msg.get("reasoning_content") or ""
    usage = raw.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    reasoning_tokens = int(
        (usage.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
    )
    if reasoning_tokens == 0 and reasoning_content:
        reasoning_tokens = tok_cl100k(reasoning_content)
    emitted_tokens_api = max(0, completion_tokens - reasoning_tokens)
    emitted_tokens_cl100k = tok_cl100k(content)
    thinking_tokens_cl100k = tok_cl100k(reasoning_content) if reasoning_content else 0

    return {
        "content": content,
        "reasoning_content_chars": len(reasoning_content),
        "finish_reason": choice.get("finish_reason"),
        "elapsed_ms": elapsed_ms,
        "prompt_tokens_api": prompt_tokens,
        "completion_tokens_api": completion_tokens,
        "thinking_tokens_api": reasoning_tokens,
        "emitted_tokens_api": emitted_tokens_api,
        "thinking_tokens_cl100k": thinking_tokens_cl100k,
        "emitted_tokens_cl100k": emitted_tokens_cl100k,
    }


def run_cli(*args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(BIN), *args],
        input=stdin_text.encode("utf-8") if stdin_text is not None else None,
        capture_output=True,
    )


def strip_markdown_fence(raw: str) -> str:
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


def run_authoring_suite(base_url: str, model: str, max_retries: int = 2) -> dict[str, Any]:
    wg_schema = (ROOT / "schemas/wake-gate.v1.schema.json").read_text(encoding="utf-8")
    ho_schema = (ROOT / "schemas/handoff.v1.schema.json").read_text(encoding="utf-8")

    prompts = [
        # 5 wake-gate/v1 prompts
        {
            "id": "wg1-garage-motion",
            "schema": "wake-gate/v1",
            "prompt": (
                "Create a `wake-gate/v1` rule with id `garage-motion-wake` (version 1) for `sensor` events. "
                "Trigger when `payload.confidence` is `gte` 0.85 AND `state.mode` equals `\"away\"`. "
                "Set `quiet_window_s` to 180. Extract `zone` from `payload.zone` (default `\"garage\"`), "
                "`confidence` from `payload.confidence`, and `device` from `meta.device_id`. "
                "Emit action `wake_agent`, severity `high`, channel `agent:home-guard`, tags `[\"motion\", \"garage\"]`."
            ),
        },
        {
            "id": "wg2-rack-overheat",
            "schema": "wake-gate/v1",
            "prompt": (
                "Create a `wake-gate/v1` rule with id `rack-overheat-escalate` (version 1) for `sensor` events. "
                "Trigger when `payload.temp_c` is `gt` 75.5 AND `payload.sensors.len()` is `gte` 2. "
                "Set `quiet_window_s` to 600. Extract `rack` from `payload.rack_id`, `temp` from `payload.temp_c`, "
                "and `first_sensor` from `payload.sensors[0]`. "
                "Emit action `escalate`, severity `critical`, channel `pager:dc-oncall`, tags `[\"thermal\", \"rack\"]`."
            ),
        },
        {
            "id": "wg3-peer-health",
            "schema": "wake-gate/v1",
            "prompt": (
                "Create a `wake-gate/v1` rule with id `peer-health-notify` (version 2) for `peer` events. "
                "Trigger when `payload.status` is `in` `[\"degraded\", \"down\"]` AND `event.cluster` `contains` `\"prod-\"`. "
                "Set `quiet_window_s` to 300. Extract `peer_id` from `meta.sender` and `status` from `payload.status`. "
                "Emit action `notify_human`, severity `medium`, channel `#ops-fleet`, tags `[\"peer\", \"health\"]`."
            ),
        },
        {
            "id": "wg4-webhook-drop",
            "schema": "wake-gate/v1",
            "prompt": (
                "Create a `wake-gate/v1` rule with id `webhook-ping-drop` (version 1) for `webhook` events. "
                "Trigger when `payload.kind` equals `\"heartbeat\"` AND `payload.urgent.exists()` equals `false`. "
                "Set `quiet_window_s` to 0. Extract `source` from `meta.source_ip`. "
                "Emit action `drop`, severity `info`, tags `[\"noise\", \"ping\"]`."
            ),
        },
        {
            "id": "wg5-timer-audit",
            "schema": "wake-gate/v1",
            "prompt": (
                "Create a `wake-gate/v1` rule with id `nightly-queue-check` (version 1) for `timer` events. "
                "Trigger when `state.backlog.len()` is `gt` 100 AND `payload.window` uses operator `exists` (no value). "
                "Set `quiet_window_s` to 3600. Extract `depth` from `state.backlog.len()` and `window` from `payload.window`. "
                "Emit action `log_only`, severity `low`, channel `log:audit`, tags `[\"queue\", \"nightly\"]`."
            ),
        },
        # 5 handoff/v1 prompts
        {
            "id": "ho1-port-migration",
            "schema": "handoff/v1",
            "prompt": (
                "Create a `handoff/v1` packet with id `port-migration-review` (version 1), status `ready_for_review`. "
                "Task: id `NET-42`, title `Move metrics endpoint from 8080 to 9443`, from_agent `agent-net`, "
                "to_agent `agent-sec`, next_action `Run TLS smoke test on port 9443`. "
                "Facts: `old_port` = 8080 (status `superseded`), `active_port` = 9443 (status `active`, supersedes `old_port`), "
                "`tls_enabled` = true. "
                "Decisions: `d1` accepted `Drop plaintext HTTP listener`. "
                "Blockers: `b1` severity `medium`, owner `agent-net`, resolved `true`, summary `Port 8080 clashed with local proxy`. "
                "Files: `config/metrics.toml` action `modified`. "
                "Checks: `cargo-test` outcome `pass`."
            ),
        },
        {
            "id": "ho2-blocked-deploy",
            "schema": "handoff/v1",
            "prompt": (
                "Create a `handoff/v1` packet with id `eu-deploy-blocked` (version 1), status `blocked`. "
                "Task: id `OPS-88`, title `Deploy wake-gate v1 to eu-west-2`, from_agent `agent-deploy`, "
                "to_agent `agent-infra`, next_action `Provision external 0600 HMAC key on runner`. "
                "Facts: `region` = `\"eu-west-2\"`, `in_repo_key_allowed` = false (status `refuted`), `target_nodes` = 12. "
                "Decisions: `d-key` accepted `Store receipt key outside repo at ~/.ilo/sig-dsl-receipt.key`. "
                "Blockers: `b-key` severity `critical`, owner `agent-infra`, resolved `false`, summary `Missing external receipt key on runner`. "
                "Files: `schemas/wake-gate.v1.schema.json` action `keep`. "
                "Checks: `policy-lint` outcome `pass`, `deploy-smoke` outcome `pending`."
            ),
        },
        {
            "id": "ho3-done-release",
            "schema": "handoff/v1",
            "prompt": (
                "Create a `handoff/v1` packet with id `crc-frame-done` (version 2), status `done`. "
                "Task: id `CORE-19`, title `Add IEEE CRC-32 trailer to SDSL binary wire`, from_agent `agent-codec`, "
                "to_agent `coordinator`, next_action `Tag local milestone`. "
                "Facts: `wire_version` = 1, `crc_poly` = `\"0xedb88320\"`, `tests_green` = true. "
                "Decisions: `d-crc` accepted `Use IEEE CRC-32 with zero external deps`, `d-md5` rejected `Use MD5 checksum`. "
                "Blockers: empty array. "
                "Files: `crates/sig-dsl-core/src/wire.rs` action `modified`, digest `a1b2c3d4e5f60718`. "
                "Checks: `unit-wire` outcome `pass`, `bitflip-fuzz` outcome `pass`."
            ),
        },
        {
            "id": "ho4-parser-triage",
            "schema": "handoff/v1",
            "prompt": (
                "Create a `handoff/v1` packet with id `parser-dupkey-triage` (version 1), status `in_progress`. "
                "Task: id `PARSE-7`, title `Reject escaped duplicate JSON keys in Stage 1`, from_agent `agent-parse`, "
                "to_agent `agent-qa`, next_action `Add surrogate pair edge cases`. "
                "Facts: `max_depth` = 32, `max_bytes` = 262144, `escape_bug_fixed` = true. "
                "Decisions: `d-unescape` accepted `Decode Unicode escapes before duplicate-key check`. "
                "Blockers: empty array. "
                "Files: `crates/sig-dsl-core/src/parse.rs` action `modified`, `fixtures/invalid/cases.json` action `modified`. "
                "Checks: `parse-vectors` outcome `pass`, `surrogate-fuzz` outcome `pending`."
            ),
        },
        {
            "id": "ho5-failed-migration",
            "schema": "handoff/v1",
            "prompt": (
                "Create a `handoff/v1` packet with id `schema-bump-failed` (version 1), status `failed`. "
                "Task: id `DB-301`, title `Backfill telemetry_v2 table on staging`, from_agent `agent-db`, "
                "to_agent `agent-lead`, next_action `Inspect lock timeout and split batch size`. "
                "Facts: `batch_size_old` = 50000 (status `superseded`), `batch_size_new` = 5000 (status `active`, supersedes `batch_size_old`), "
                "`rows_migrated` = 12000. "
                "Decisions: `d-split` deferred `Switch to online shadow table copy`. "
                "Blockers: `b-lock` severity `high`, owner `agent-db`, resolved `false`, summary `Staging table lock timeout exceeded 30s`. "
                "Files: `migrations/004_telemetry.sql` action `read`. "
                "Checks: `staging-backfill` outcome `fail`, detail `lock_timeout after 30s`."
            ),
        },
    ]

    results = []
    for item in prompts:
        schema_txt = wg_schema if item["schema"] == "wake-gate/v1" else ho_schema
        sys_msg = (
            "You author strict JSON documents conforming to the schema below. "
            "Emit ONLY the raw JSON object — no markdown code fences, no prose, no explanations.\n\n"
            f"JSON SCHEMA:\n{schema_txt}"
        )
        messages = [
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": item["prompt"]},
        ]

        attempts = []
        passed = False
        first_shot_pass = False
        final_json = None

        for attempt_idx in range(1, max_retries + 2):
            resp = chat_completion(base_url, model, messages, max_tokens=4096, temperature=0.0)
            raw_content = resp["content"].strip()

            # Check strict raw output first (honest check against actual CLI).
            chk = run_cli("check", "-", stdin_text=raw_content)
            chk_json = json.loads(chk.stdout.decode("utf-8"))
            used_fence_strip = False
            candidate = raw_content

            # If raw failed at parse ONLY due to markdown fences, note that explicitly
            # and keep strict check result honest (retry tells model to drop fences).
            if chk.returncode == 0 and chk_json.get("ok"):
                passed = True
                if attempt_idx == 1:
                    first_shot_pass = True
                final_json = candidate
            else:
                # Also record whether stripping fences alone would have passed (diagnostic note).
                stripped = strip_markdown_fence(raw_content)
                if stripped != raw_content:
                    used_fence_strip = True

            attempts.append(
                {
                    "attempt": attempt_idx,
                    "ok": chk.returncode == 0 and bool(chk_json.get("ok")),
                    "failed_stage": chk_json.get("failed_stage"),
                    "error_codes": [d.get("code") for d in chk_json.get("diagnostics", [])],
                    "had_markdown_fence": used_fence_strip,
                    "elapsed_ms": resp["elapsed_ms"],
                    "prompt_tokens_api": resp["prompt_tokens_api"],
                    "completion_tokens_api": resp["completion_tokens_api"],
                    "thinking_tokens_api": resp["thinking_tokens_api"],
                    "emitted_tokens_api": resp["emitted_tokens_api"],
                    "thinking_tokens_cl100k": resp["thinking_tokens_cl100k"],
                    "emitted_tokens_cl100k": resp["emitted_tokens_cl100k"],
                }
            )

            if passed:
                break

            messages.append({"role": "assistant", "content": raw_content})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Your JSON was refused by `sig-dsl check`. Fix all diagnostics below and "
                        "emit ONLY the corrected raw JSON object (no markdown fences):\n"
                        + json.dumps(chk_json, indent=2)
                    ),
                }
            )

        wire_stats = None
        if final_json is not None:
            canon = run_cli("normalize", "-", stdin_text=final_json).stdout.decode("utf-8").strip()
            sig_txt = (
                run_cli("encode", "--format", "sig-text", "-", stdin_text=final_json)
                .stdout.decode("utf-8")
                .strip()
            )
            wire_bytes = run_cli("encode", "--format", "binary", "-", stdin_text=final_json).stdout
            human = (
                run_cli("render-human", "--from", "json", "-", stdin_text=final_json)
                .stdout.decode("utf-8")
            )
            wire_stats = {
                "raw_json_bytes": len(final_json.encode("utf-8")),
                "raw_json_tokens_cl100k": tok_cl100k(final_json),
                "canonical_json_bytes": len(canon.encode("utf-8")),
                "canonical_json_tokens_cl100k": tok_cl100k(canon),
                "sig_v7_text_bytes": len(sig_txt.encode("utf-8")),
                "sig_v7_text_tokens_cl100k": tok_cl100k(sig_txt),
                "sdsl_binary_wire_bytes": len(wire_bytes),
                "human_markdown_bytes": len(human.encode("utf-8")),
                "human_markdown_tokens_cl100k": tok_cl100k(human),
            }

        results.append(
            {
                "id": item["id"],
                "schema": item["schema"],
                "first_shot_pass": first_shot_pass,
                "final_pass": passed,
                "attempts_used": len(attempts),
                "attempts": attempts,
                "wire_stats": wire_stats,
            }
        )
        status_ch = "1ST" if first_shot_pass else ("RETRY" if passed else "FAIL")
        a1 = attempts[0]
        print(
            f"  [{status_ch:5}] {item['id']:22} think={a1['thinking_tokens_api']:4d} "
            f"emit={a1['emitted_tokens_api']:3d} (cl100k={a1['emitted_tokens_cl100k']:3d}) "
            f"wire={wire_stats['sdsl_binary_wire_bytes'] if wire_stats else 0:3d}B",
            flush=True,
        )

    n = len(results)
    wg_res = [r for r in results if r["schema"] == "wake-gate/v1"]
    ho_res = [r for r in results if r["schema"] == "handoff/v1"]

    passed_wire = [r["wire_stats"] for r in results if r["wire_stats"] is not None]
    all_a1 = [r["attempts"][0] for r in results]
    all_attempts = [a for r in results for a in r["attempts"]]

    summary = {
        "total_prompts": n,
        "first_shot_passes": sum(1 for r in results if r["first_shot_pass"]),
        "first_shot_rate": round(sum(1 for r in results if r["first_shot_pass"]) / n, 4),
        "retry_adjusted_passes": sum(1 for r in results if r["final_pass"]),
        "retry_adjusted_rate": round(sum(1 for r in results if r["final_pass"]) / n, 4),
        "wake_gate_first_shot": f"{sum(1 for r in wg_res if r['first_shot_pass'])}/{len(wg_res)}",
        "wake_gate_final": f"{sum(1 for r in wg_res if r['final_pass'])}/{len(wg_res)}",
        "handoff_first_shot": f"{sum(1 for r in ho_res if r['first_shot_pass'])}/{len(ho_res)}",
        "handoff_final": f"{sum(1 for r in ho_res if r['final_pass'])}/{len(ho_res)}",
        "first_shot_thinking_tokens_api_total": sum(a["thinking_tokens_api"] for a in all_a1),
        "first_shot_emitted_tokens_api_total": sum(a["emitted_tokens_api"] for a in all_a1),
        "first_shot_emitted_tokens_cl100k_total": sum(a["emitted_tokens_cl100k"] for a in all_a1),
        "all_attempts_thinking_tokens_api_total": sum(a["thinking_tokens_api"] for a in all_attempts),
        "all_attempts_emitted_tokens_api_total": sum(a["emitted_tokens_api"] for a in all_attempts),
        "avg_emitted_json_cl100k_tokens": round(
            sum(w["canonical_json_tokens_cl100k"] for w in passed_wire) / max(1, len(passed_wire)), 1
        ),
        "avg_sdsl_wire_bytes": round(
            sum(w["sdsl_binary_wire_bytes"] for w in passed_wire) / max(1, len(passed_wire)), 1
        ),
        "avg_canonical_json_bytes": round(
            sum(w["canonical_json_bytes"] for w in passed_wire) / max(1, len(passed_wire)), 1
        ),
        "avg_wire_vs_canonical_byte_compression_x": round(
            sum(w["canonical_json_bytes"] for w in passed_wire)
            / max(1, sum(w["sdsl_binary_wire_bytes"] for w in passed_wire)),
            2,
        ),
    }

    return {"summary": summary, "cases": results}


def build_adversarial_scenarios() -> list[dict[str, Any]]:
    """Three apples-to-apples adversarial handoffs containing the exact same facts,
    decisions, blockers, files, and checks in both conversational English prose
    (with mid-thread revisions, negations, and superseded claims) and typed `handoff/v1`."""
    return [
        {
            "id": "adv1-port-and-rollback",
            "prose": (
                "Handoff packet `adv-port-rollback` (revision 3) from `agent-net` to `agent-sec` for task `NET-401`: "
                "Finalize telemetry TLS cutover. Current overall status is `blocked`.\n\n"
                "Context and facts (please read carefully because several earlier values changed):\n"
                "- Originally we configured the metrics listener on port 8080 (`port_v1`), and then briefly moved it "
                "to 8443 (`port_v2`) during staging. Both `port_v1` and `port_v2` are now superseded — do not use either.\n"
                "- The current active listening port (`port_active`, which supersedes `port_v2`) is 9443.\n"
                "- An earlier thread suspected a memory leak in the wire codec (`codec_mem_leak`), which profiling "
                "completely disproved; that claim is refuted (value: false).\n\n"
                "Decisions recorded so far:\n"
                "- `d-rollback` was REJECTED: we will NOT roll back to plaintext HTTP because compliance forbids "
                "unencrypted telemetry.\n"
                "- `d-keep-crc` was ACCEPTED: retain the IEEE CRC-32 trailer on all frames.\n\n"
                "Blockers:\n"
                "- `b-port-8080` (medium severity, owned by `agent-net`): the local port 8080 proxy clash is now RESOLVED.\n"
                "- `b-tls-cert` (high severity, owned by `agent-sec`): staging SAN cert is still missing "
                "`metrics.internal` — this blocker remains OPEN.\n\n"
                "Files touched: modified `config/metrics.toml`.\n"
                "Checks: `crc-unit` passed; `tls-handshake` is still pending.\n"
                "Next action: Issue updated SAN cert and verify TLS handshake on 9443."
            ),
            "handoff": {
                "schema": "handoff/v1",
                "id": "adv-port-rollback",
                "version": 3,
                "task": {
                    "id": "NET-401",
                    "title": "Finalize telemetry TLS cutover",
                    "from_agent": "agent-net",
                    "to_agent": "agent-sec",
                    "next_action": "Issue updated SAN cert and verify TLS handshake on 9443",
                },
                "status": "blocked",
                "facts": [
                    {"key": "port_v1", "value": 8080, "status": "superseded"},
                    {"key": "port_v2", "value": 8443, "status": "superseded", "supersedes": "port_v1"},
                    {"key": "port_active", "value": 9443, "status": "active", "supersedes": "port_v2"},
                    {"key": "codec_mem_leak", "value": False, "status": "refuted"},
                ],
                "decisions": [
                    {
                        "id": "d-rollback",
                        "summary": "Roll back to plaintext HTTP",
                        "status": "rejected",
                        "rationale": "Compliance forbids unencrypted telemetry",
                    },
                    {
                        "id": "d-keep-crc",
                        "summary": "Retain IEEE CRC-32 trailer",
                        "status": "accepted",
                    },
                ],
                "blockers": [
                    {
                        "id": "b-port-8080",
                        "summary": "Port 8080 proxy clash",
                        "severity": "medium",
                        "owner": "agent-net",
                        "resolved": True,
                    },
                    {
                        "id": "b-tls-cert",
                        "summary": "Staging SAN cert missing metrics.internal",
                        "severity": "high",
                        "owner": "agent-sec",
                        "resolved": False,
                    },
                ],
                "files": [{"path": "config/metrics.toml", "action": "modified"}],
                "checks": [
                    {"name": "crc-unit", "outcome": "pass"},
                    {"name": "tls-handshake", "outcome": "pending"},
                ],
            },
        },
        {
            "id": "adv2-batch-and-region",
            "prose": (
                "Handoff packet `adv-batch-region` (revision 2) from `agent-db` to `agent-infra` for task `OPS-512`: "
                "Backfill sensor archive in target region. Overall status is `blocked`.\n\n"
                "Facts and revisions (watch out for superseded parameters):\n"
                "- We initially planned to run against `us-east-1` (`region_old`) with a batch size of 50000 "
                "(`batch_old`). Both were superseded after the latency review and must not be used.\n"
                "- The active target region is `eu-west-2` (`region_active`, supersedes `region_old`) and the active "
                "batch size is 2500 (`batch_active`, supersedes `batch_old`).\n"
                "- An earlier note claimed a full shadow table copy was required (`shadow_copy_required`), which our "
                "dry-run disproved — mark `shadow_copy_required` as refuted (value: false).\n\n"
                "Decisions:\n"
                "- `d-truncate-logs` was REJECTED: do NOT truncate audit logs to speed up backfill.\n"
                "- `d-incremental-batch` was ACCEPTED: run 2500-row batches with 200ms sleep.\n\n"
                "Blockers:\n"
                "- `b-iam-role` (medium severity, owned by `agent-infra`): the IAM role assumption bug is already RESOLVED.\n"
                "- `b-kms-key` (critical severity, owned by `agent-infra`): KMS decrypt grant is missing in eu-west-2 "
                "— this blocker is still OPEN.\n\n"
                "Files: keep `migrations/009_archive.sql`.\n"
                "Checks: `dry-run-lock` passed; `kms-access` failed (`AccessDeniedException in eu-west-2`).\n"
                "Next action: Attach eu-west-2 KMS decrypt policy and resume 2500-row backfill."
            ),
            "handoff": {
                "schema": "handoff/v1",
                "id": "adv-batch-region",
                "version": 2,
                "task": {
                    "id": "OPS-512",
                    "title": "Backfill sensor archive in target region",
                    "from_agent": "agent-db",
                    "to_agent": "agent-infra",
                    "next_action": "Attach eu-west-2 KMS decrypt policy and resume 2500-row backfill",
                },
                "status": "blocked",
                "facts": [
                    {"key": "region_old", "value": "us-east-1", "status": "superseded"},
                    {"key": "region_active", "value": "eu-west-2", "status": "active", "supersedes": "region_old"},
                    {"key": "batch_old", "value": 50000, "status": "superseded"},
                    {"key": "batch_active", "value": 2500, "status": "active", "supersedes": "batch_old"},
                    {"key": "shadow_copy_required", "value": False, "status": "refuted"},
                ],
                "decisions": [
                    {
                        "id": "d-truncate-logs",
                        "summary": "Truncate audit logs to speed up backfill",
                        "status": "rejected",
                    },
                    {
                        "id": "d-incremental-batch",
                        "summary": "Run 2500-row batches with 200ms sleep",
                        "status": "accepted",
                    },
                ],
                "blockers": [
                    {
                        "id": "b-iam-role",
                        "summary": "IAM role assumption bug",
                        "severity": "medium",
                        "owner": "agent-infra",
                        "resolved": True,
                    },
                    {
                        "id": "b-kms-key",
                        "summary": "KMS decrypt grant missing in eu-west-2",
                        "severity": "critical",
                        "owner": "agent-infra",
                        "resolved": False,
                    },
                ],
                "files": [{"path": "migrations/009_archive.sql", "action": "keep"}],
                "checks": [
                    {"name": "dry-run-lock", "outcome": "pass"},
                    {"name": "kms-access", "outcome": "fail", "detail": "AccessDeniedException in eu-west-2"},
                ],
            },
        },
        {
            "id": "adv3-rate-limit-incident",
            "prose": (
                "Incident handoff packet `adv-rate-limit` (revision 2) from `agent-sre` to `agent-sdk` for task "
                "`INC-77`: Mitigate edge gateway 429 burst. Current status is `blocked`.\n\n"
                "Facts (do not act on superseded or refuted hypotheses):\n"
                "- The initial pager hypothesis blamed an external DDoS (`ddos_attack`), which packet captures "
                "refuted (value: false, status: refuted).\n"
                "- The confirmed active root cause is a client retry storm (`retry_storm` = true).\n"
                "- The old per-device rate limit of 500 rpm (`limit_old`) was superseded during mitigation; "
                "the active cap is now 120 rpm (`limit_active`, supersedes `limit_old`).\n\n"
                "Decisions:\n"
                "- `d-block-asn` was REJECTED: blocking the upstream ASN would disconnect healthy gateways.\n"
                "- `d-backoff-jitter` was ACCEPTED: add exponential backoff with full jitter.\n\n"
                "Blockers:\n"
                "- `b-cache-flush` (medium severity, owned by `agent-sre`): stale token bucket cache is RESOLVED.\n"
                "- `b-sdk-patch` (high severity, owned by `agent-sdk`): v2.4 client still lacks jittered retry "
                "— this blocker remains OPEN.\n\n"
                "Files: read `sdk/retry.rs`.\n"
                "Checks: `pcap-triage` passed; `load-120rpm` is still pending.\n"
                "Next action: Ship jittered retry patch in sdk/retry.rs and re-run load test at 120 rpm."
            ),
            "handoff": {
                "schema": "handoff/v1",
                "id": "adv-rate-limit",
                "version": 2,
                "task": {
                    "id": "INC-77",
                    "title": "Mitigate edge gateway 429 burst",
                    "from_agent": "agent-sre",
                    "to_agent": "agent-sdk",
                    "next_action": "Ship jittered retry patch in sdk/retry.rs and re-run load test at 120 rpm",
                },
                "status": "blocked",
                "facts": [
                    {"key": "ddos_attack", "value": False, "status": "refuted"},
                    {"key": "retry_storm", "value": True, "status": "active"},
                    {"key": "limit_old", "value": 500, "status": "superseded"},
                    {"key": "limit_active", "value": 120, "status": "active", "supersedes": "limit_old"},
                ],
                "decisions": [
                    {
                        "id": "d-block-asn",
                        "summary": "Block upstream ASN",
                        "status": "rejected",
                        "rationale": "Would disconnect healthy gateways",
                    },
                    {
                        "id": "d-backoff-jitter",
                        "summary": "Add exponential backoff with full jitter",
                        "status": "accepted",
                    },
                ],
                "blockers": [
                    {
                        "id": "b-cache-flush",
                        "summary": "Stale token bucket cache",
                        "severity": "medium",
                        "owner": "agent-sre",
                        "resolved": True,
                    },
                    {
                        "id": "b-sdk-patch",
                        "summary": "v2.4 client lacks jittered retry",
                        "severity": "high",
                        "owner": "agent-sdk",
                        "resolved": False,
                    },
                ],
                "files": [{"path": "sdk/retry.rs", "action": "read"}],
                "checks": [
                    {"name": "pcap-triage", "outcome": "pass"},
                    {"name": "load-120rpm", "outcome": "pending"},
                ],
            },
        },
    ]


def ground_truth_from_handoff(h: dict[str, Any]) -> dict[str, Any]:
    active_facts = {}
    inactive_keys = []
    for f in h["facts"]:
        st = f.get("status", "active")
        if st == "active":
            active_facts[f["key"]] = f["value"]
        else:
            inactive_keys.append(f["key"])
    accepted_decisions = sorted(d["id"] for d in h["decisions"] if d["status"] == "accepted")
    rejected_decisions = sorted(d["id"] for d in h["decisions"] if d["status"] == "rejected")
    unresolved_blockers = sorted(b["id"] for b in h["blockers"] if not b.get("resolved", False))
    return {
        "active_facts": active_facts,
        "superseded_or_refuted_keys": sorted(inactive_keys),
        "accepted_decision_ids": accepted_decisions,
        "rejected_decision_ids": rejected_decisions,
        "unresolved_blocker_ids": unresolved_blockers,
    }


def score_adversarial(got_raw: str, truth: dict[str, Any]) -> dict[str, Any]:
    try:
        got = json.loads(strip_markdown_fence(got_raw))
    except Exception as exc:
        return {"ok": False, "misses": [f"json_parse_error:{exc}"], "got": None}
    if not isinstance(got, dict):
        return {"ok": False, "misses": ["not_object"], "got": got}

    misses = []
    if got.get("active_facts") != truth["active_facts"]:
        misses.append("active_facts")
    if sorted(str(x) for x in (got.get("superseded_or_refuted_keys") or [])) != truth["superseded_or_refuted_keys"]:
        misses.append("superseded_or_refuted_keys")
    if sorted(str(x) for x in (got.get("accepted_decision_ids") or [])) != truth["accepted_decision_ids"]:
        misses.append("accepted_decision_ids")
    if sorted(str(x) for x in (got.get("rejected_decision_ids") or [])) != truth["rejected_decision_ids"]:
        misses.append("rejected_decision_ids")
    if sorted(str(x) for x in (got.get("unresolved_blocker_ids") or [])) != truth["unresolved_blocker_ids"]:
        misses.append("unresolved_blocker_ids")
    return {"ok": not misses, "misses": misses, "got": got}


SIG_LEGEND_HEADER = (
    "SIG v7 handoff legend: [7,\"ho\",[id,ver,status,[tid,title,from,to,next],facts,decisions,blockers,files,checks]]. "
    "facts=[key,val,st?,sup?] (st: omitted/a=active, s=superseded, r=refuted). "
    "decisions=[id,st,summary,rat?] (ac=accepted, rj=rejected, sp=superseded, df=deferred). "
    "blockers=[id,sev,resolved(0=open,1=resolved),summary,owner?]."
)

RECEIVER_SYSTEM = (
    "You are a receiving agent recovering exact active state from a peer handoff. "
    "Reply with ONLY a raw JSON object (no markdown fences) with these exact 5 keys:\n"
    "{\n"
    '  "active_facts": { "<key>": <value>, ... },\n'
    '  "superseded_or_refuted_keys": ["<key>", ...],\n'
    '  "accepted_decision_ids": ["<id>", ...],\n'
    '  "rejected_decision_ids": ["<id>", ...],\n'
    '  "unresolved_blocker_ids": ["<id>", ...]\n'
    "}\n"
    "Include ONLY active facts in `active_facts`. Put superseded/refuted fact keys in `superseded_or_refuted_keys`. "
    "Include ONLY unresolved/open blockers in `unresolved_blocker_ids`."
)


def run_adversarial_and_compression(base_url: str, model: str) -> dict[str, Any]:
    scenarios = build_adversarial_scenarios()
    rows = []

    for sc in scenarios:
        raw_json = json.dumps(sc["handoff"], indent=2)
        chk = run_cli("check", "-", stdin_text=raw_json)
        assert chk.returncode == 0, f"adversarial fixture {sc['id']} invalid: {chk.stdout.decode()}"

        canon_json = run_cli("normalize", "-", stdin_text=raw_json).stdout.decode("utf-8").strip()
        sig_text = (
            run_cli("encode", "--format", "sig-text", "-", stdin_text=raw_json)
            .stdout.decode("utf-8")
            .strip()
        )
        wire_bytes = run_cli("encode", "--format", "binary", "-", stdin_text=raw_json).stdout
        human_md = (
            run_cli("render-human", "--from", "json", "-", stdin_text=raw_json)
            .stdout.decode("utf-8")
        )
        prose = sc["prose"]
        truth = ground_truth_from_handoff(sc["handoff"])

        compression = {
            "prose_bytes": len(prose.encode("utf-8")),
            "prose_tokens_cl100k": tok_cl100k(prose),
            "canonical_json_bytes": len(canon_json.encode("utf-8")),
            "canonical_json_tokens_cl100k": tok_cl100k(canon_json),
            "sig_v7_text_bytes": len(sig_text.encode("utf-8")),
            "sig_v7_text_tokens_cl100k": tok_cl100k(sig_text),
            "human_markdown_bytes": len(human_md.encode("utf-8")),
            "human_markdown_tokens_cl100k": tok_cl100k(human_md),
            "sdsl_binary_wire_bytes": len(wire_bytes),
            "wire_vs_prose_byte_ratio": round(len(prose.encode("utf-8")) / len(wire_bytes), 2),
            "sig_text_vs_prose_token_ratio": round(tok_cl100k(prose) / tok_cl100k(sig_text), 2),
            "sig_text_vs_canonical_json_token_ratio": round(
                tok_cl100k(canon_json) / tok_cl100k(sig_text), 2
            ),
        }

        arms_in = {
            "prose": prose,
            "sig_v7_text": f"{SIG_LEGEND_HEADER}\nPACKET: {sig_text}",
            "wire_human": human_md,
        }
        arm_results = {}
        for arm_name, payload_text in arms_in.items():
            resp = chat_completion(
                base_url,
                model,
                [
                    {"role": "system", "content": RECEIVER_SYSTEM},
                    {"role": "user", "content": payload_text},
                ],
                max_tokens=2048,
                temperature=0.0,
            )
            scored = score_adversarial(resp["content"], truth)
            arm_results[arm_name] = {
                "ok": scored["ok"],
                "misses": scored["misses"],
                "got": scored["got"],
                "payload_tokens_cl100k": tok_cl100k(payload_text),
                "packet_only_tokens_cl100k": (
                    tok_cl100k(sig_text) if arm_name == "sig_v7_text" else tok_cl100k(payload_text)
                ),
                "prompt_tokens_api": resp["prompt_tokens_api"],
                "thinking_tokens_api": resp["thinking_tokens_api"],
                "emitted_tokens_api": resp["emitted_tokens_api"],
                "elapsed_ms": resp["elapsed_ms"],
            }
            print(
                f"  [ADV] {sc['id']:24} arm={arm_name:11} ok={str(scored['ok']):5} "
                f"misses={scored['misses']} pkt_tok={arm_results[arm_name]['packet_only_tokens_cl100k']:3d} "
                f"think={resp['thinking_tokens_api']:4d}",
                flush=True,
            )

        rows.append(
            {
                "id": sc["id"],
                "ground_truth": truth,
                "compression": compression,
                "arms": arm_results,
            }
        )

    totals = {
        "prose_tokens_cl100k_total": sum(r["compression"]["prose_tokens_cl100k"] for r in rows),
        "canonical_json_tokens_cl100k_total": sum(
            r["compression"]["canonical_json_tokens_cl100k"] for r in rows
        ),
        "sig_v7_text_tokens_cl100k_total": sum(
            r["compression"]["sig_v7_text_tokens_cl100k"] for r in rows
        ),
        "human_markdown_tokens_cl100k_total": sum(
            r["compression"]["human_markdown_tokens_cl100k"] for r in rows
        ),
        "prose_bytes_total": sum(r["compression"]["prose_bytes"] for r in rows),
        "sdsl_binary_wire_bytes_total": sum(r["compression"]["sdsl_binary_wire_bytes"] for r in rows),
    }
    totals["wire_vs_prose_byte_ratio"] = round(
        totals["prose_bytes_total"] / totals["sdsl_binary_wire_bytes_total"], 2
    )
    totals["sig_text_vs_prose_token_ratio"] = round(
        totals["prose_tokens_cl100k_total"] / totals["sig_v7_text_tokens_cl100k_total"], 2
    )
    totals["sig_text_vs_canonical_json_token_ratio"] = round(
        totals["canonical_json_tokens_cl100k_total"] / totals["sig_v7_text_tokens_cl100k_total"], 2
    )

    arm_summary = {}
    for arm_name in ("prose", "sig_v7_text", "wire_human"):
        arm_summary[arm_name] = {
            "exact_passes": sum(1 for r in rows if r["arms"][arm_name]["ok"]),
            "total": len(rows),
            "misreads": sum(0 if r["arms"][arm_name]["ok"] else 1 for r in rows),
            "prompt_tokens_api_total": sum(r["arms"][arm_name]["prompt_tokens_api"] for r in rows),
            "thinking_tokens_api_total": sum(
                r["arms"][arm_name]["thinking_tokens_api"] for r in rows
            ),
            "emitted_tokens_api_total": sum(
                r["arms"][arm_name]["emitted_tokens_api"] for r in rows
            ),
        }

    return {"totals": totals, "arm_summary": arm_summary, "scenarios": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="http://spark3.tail1af4ee.ts.net:8888/v1")
    ap.add_argument("--model", default="Qwen4-35B-FP8")
    ap.add_argument("--secondary-endpoint", default="http://spark1.tail1af4ee.ts.net:8888/v1")
    ap.add_argument("--secondary-model", default="DeepSeek-V4.1-Flash-1214")
    ap.add_argument("--skip-secondary", action="store_true")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    args = ap.parse_args()

    if not BIN.exists():
        raise SystemExit(f"binary missing at {BIN}; run `cargo build --workspace` first")

    # 1. Measure schema & valid fixture cl100k_base counts via sibling script
    tok_proc = subprocess.run(
        [sys.executable, str(ROOT / "bench/count_schema_tokens.py")],
        capture_output=True,
        check=True,
    )
    token_inventory = json.loads(tok_proc.stdout.decode("utf-8"))

    # 2. Run primary untrained Spark model
    models_avail = check_models(args.endpoint)
    if args.model not in models_avail:
        raise SystemExit(f"model `{args.model}` not listed on {args.endpoint}: {models_avail}")

    runs = []
    targets = [(args.endpoint, args.model)]
    if not args.skip_secondary:
        try:
            sec_models = check_models(args.secondary_endpoint)
            if args.secondary_model in sec_models:
                targets.append((args.secondary_endpoint, args.secondary_model))
        except Exception as exc:
            print(f"warning: secondary endpoint unavailable ({exc}); continuing with primary only")

    for idx, (ep, mdl) in enumerate(targets):
        print(f"\n=== Running live $0 Spark benchmark: {mdl} @ {ep} ===", flush=True)
        try:
            authoring = run_authoring_suite(ep, mdl, max_retries=2)
            adversarial = run_adversarial_and_compression(ep, mdl)
            runs.append(
                {
                    "endpoint": ep,
                    "model": mdl,
                    "cost_usd": 0.0,
                    "authoring": authoring,
                    "adversarial_and_compression": adversarial,
                }
            )
        except Exception as exc:
            if idx == 0:
                raise
            print(f"warning: secondary model {mdl} @ {ep} failed ({exc}); keeping primary run", flush=True)
            runs.append(
                {
                    "endpoint": ep,
                    "model": mdl,
                    "cost_usd": 0.0,
                    "error": str(exc),
                }
            )

    payload = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cost_usd": 0.0,
        "tokenizer": "cl100k_base",
        "token_inventory": token_inventory,
        "runs": runs,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved raw benchmark JSON to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
