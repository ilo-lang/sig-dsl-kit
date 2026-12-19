#!/usr/bin/env python3
"""Wave 2 Track B: 3-model x 25-handoff adversarial multi-agent benchmark ($0.00 Spark).

Runs across:
  - spark1 (DeepSeek-V4.1-Flash-1214) — STRICTLY workers=1 (100% sequential; OOM safety!)
  - spark3 (Qwen4-35B-FP8)            — workers=2
  - spark4 (Inkling-2-Mini)           — workers=1 (gentle; shared GPU memory)

Part 1 (Comprehension & Thinking-Token Study):
  25 adversarial peer-handoff/v1 handoffs x 3 representations (prose, sig_v7_text, wire_human
  decoded directly from SDSL binary) x 3 Spark reasoning models.
  Scores strict exact match on {active_facts, accepted_decisions, open_blockers},
  superseded/refuted/rejected/resolved leaks, API reasoning_tokens (thinking) vs emitted tokens,
  prompt tokens, cl100k_base packet tokens, and SDSL binary byte size.

Part 2 (Untrained Authoring Study):
  10 prompts (5 peer-handoff/v1 + 5 tool-policy/v1, max 2 retries on `sig-dsl check` error)
  across all 3 Spark models. Measures first-shot valid rate, retry-adjusted pass rate,
  mean thinking tokens, mean emitted tokens, and SDSL binary byte compression.

Hard guardrails:
  - Refuses any endpoint outside local/Spark Tailnet hosts ($0.00 spend).
  - Hard-enforces workers=1 on spark1 (assertion + Lock).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import pathlib
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

import tiktoken

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "debug" / "sig-dsl"
DATASET_PATH = ROOT / "bench" / "adversarial_handoffs_25.json"
DEFAULT_OUT = pathlib.Path(
    "/Users/dan/code/future-of-agents/research/wave2-trackB-multimodel-handoffs-2026-12-19.json"
)

ALLOWED_HOSTS = {
    "spark1.tail1af4ee.ts.net",
    "spark3.tail1af4ee.ts.net",
    "spark4.tail1af4ee.ts.net",
    "localhost",
    "127.0.0.1",
}

DEFAULT_TARGETS = [
    {
        "alias": "spark1",
        "endpoint": "http://spark1.tail1af4ee.ts.net:8888/v1",
        "model": "DeepSeek-V4.1-Flash-1214",
        "workers": 1,  # STRICTLY 1 — never exceed!
    },
    {
        "alias": "spark3",
        "endpoint": "http://spark3.tail1af4ee.ts.net:8888/v1",
        "model": "Qwen4-35B-FP8",
        "workers": 2,
    },
    {
        "alias": "spark4",
        "endpoint": "http://spark4.tail1af4ee.ts.net:8888/v1",
        "model": "Inkling-2-Mini",
        "workers": 1,  # Gentle on spark4 GPU memory
    },
]

ENC = tiktoken.get_encoding("cl100k_base")
PRINT_LOCK = threading.Lock()
SPARK1_LOCK = threading.Lock()


def log(msg: str) -> None:
    with PRINT_LOCK:
        print(msg, flush=True)


def tok_cl100k(text: str) -> int:
    return len(ENC.encode(text))


def assert_zero_spend_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"REFUSED: endpoint host `{host}` is not an allowed $0 Spark/local host ({sorted(ALLOWED_HOSTS)})"
        )
    return host


def http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 120,
    retries: int = 2,
) -> dict[str, Any]:
    host = assert_zero_spend_url(url)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    last_err: Exception | None = None

    def _do_once() -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"} if data is not None else {},
            method="POST" if data is not None else "GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    for attempt in range(retries + 1):
        try:
            # Extra defense-in-depth lock so spark1 NEVER receives >1 concurrent request.
            if host == "spark1.tail1af4ee.ts.net":
                with SPARK1_LOCK:
                    return _do_once()
            return _do_once()
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2.0 * (attempt + 1))
    assert last_err is not None
    raise last_err


def check_models(base_url: str) -> list[str]:
    assert_zero_spend_url(base_url)
    body = http_json(f"{base_url.rstrip('/')}/models", payload=None, timeout=15, retries=1)
    return [m["id"] for m in body.get("data", [])]


def chat_completion(
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = 4096,
    temperature: float = 0.0,
    timeout: int = 120,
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
        timeout=timeout,
        retries=2,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

    choice = raw["choices"][0]
    msg = choice["message"]
    content = msg.get("content") or ""
    reasoning_content = msg.get("reasoning_content") or ""
    usage = raw.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    reasoning_tokens_api = int(
        (usage.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
    )
    reasoning_source = "api"
    if reasoning_tokens_api == 0 and reasoning_content:
        reasoning_tokens_api = tok_cl100k(reasoning_content)
        reasoning_source = "cl100k_fallback"
    emitted_tokens_api = max(0, completion_tokens - reasoning_tokens_api)
    thinking_tokens_cl100k = tok_cl100k(reasoning_content) if reasoning_content else 0
    emitted_tokens_cl100k = tok_cl100k(content)

    return {
        "content": content,
        "reasoning_content_chars": len(reasoning_content),
        "reasoning_source": reasoning_source,
        "finish_reason": choice.get("finish_reason"),
        "elapsed_ms": elapsed_ms,
        "prompt_tokens_api": prompt_tokens,
        "completion_tokens_api": completion_tokens,
        "thinking_tokens_api": reasoning_tokens_api,
        "emitted_tokens_api": emitted_tokens_api,
        "thinking_tokens_cl100k": thinking_tokens_cl100k,
        "emitted_tokens_cl100k": emitted_tokens_cl100k,
    }


def run_cli(*args: str, stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(BIN), *args],
        input=stdin_bytes,
        capture_output=True,
    )


def strip_markdown_fence(raw: str) -> str:
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


def strict_scalar_eq(a: Any, b: Any) -> bool:
    """Type-aware JSON scalar equality (prevents Python's True == 1 pitfall)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b) and (isinstance(a, int) == isinstance(b, int) or float(a) == float(b))
    return type(a) is type(b) and a == b


def strict_dict_eq(got: Any, expected: dict[str, Any]) -> bool:
    if not isinstance(got, dict):
        return False
    if set(got.keys()) != set(expected.keys()):
        return False
    return all(strict_scalar_eq(got[k], expected[k]) for k in expected)


SIG_PH_LEGEND = (
    'SIG v7 peer-handoff legend: [7,"ph",[id,from,to,status,active_facts,superseded_claims,decisions,open_blockers,verified_files,next_actions]]. '
    "status: ip=in_progress, bk=blocked, dn=done, ho=handoff. "
    "active_facts=[key,value,source]. "
    "superseded_claims=[key,value,disp(s=superseded,r=refuted),reason,replaced_by?] (DO NOT include in active_facts). "
    "decisions=[id,st(ac=accepted,rj=rejected),summary,rationale]. "
    "open_blockers=[id,resolved(0=open,1=resolved),summary,owner?]. "
    "verified_files=[path,sha256_or_null,status?(p=pass,f=fail,w=pending,v=verified)]."
)

RECEIVER_SYSTEM = (
    "You are a receiving engineering agent extracting exact current active state from a peer handoff.\n"
    "Reply with ONLY a raw JSON object (no markdown fences, no commentary) with these exact 3 keys:\n"
    "{\n"
    '  "active_facts": { "<key>": <value>, ... },\n'
    '  "accepted_decisions": ["<id>", ...],\n'
    '  "open_blockers": ["<id>", ...]\n'
    "}\n"
    "Rules:\n"
    "- `active_facts`: include ONLY currently active facts using their exact keys and JSON scalar types "
    "(numbers as numbers, booleans as booleans, strings as strings). NEVER include superseded or refuted claims.\n"
    "- `accepted_decisions`: include ONLY decision IDs that were accepted (exclude rejected decisions).\n"
    "- `open_blockers`: include ONLY blocker IDs that remain open / unresolved (resolved=false; exclude resolved blockers)."
)


def score_comprehension(got_raw: str, truth: dict[str, Any]) -> dict[str, Any]:
    cleaned = strip_markdown_fence(got_raw)
    try:
        got = json.loads(cleaned)
    except Exception as exc:
        return {
            "exact_match": False,
            "misses": [f"json_parse_error:{exc}"],
            "superseded_leaks": 0,
            "rejected_decision_leaks": 0,
            "resolved_blocker_leaks": 0,
            "total_leaks": 0,
            "got": None,
        }

    if not isinstance(got, dict):
        return {
            "exact_match": False,
            "misses": ["not_object"],
            "superseded_leaks": 0,
            "rejected_decision_leaks": 0,
            "resolved_blocker_leaks": 0,
            "total_leaks": 0,
            "got": got,
        }

    misses: list[str] = []
    got_facts = got.get("active_facts")
    if not strict_dict_eq(got_facts, truth["active_facts"]):
        misses.append("active_facts")

    got_dec = got.get("accepted_decisions")
    if not isinstance(got_dec, list) or sorted(str(x) for x in got_dec) != truth["accepted_decisions"]:
        misses.append("accepted_decisions")

    got_blk = got.get("open_blockers")
    if not isinstance(got_blk, list) or sorted(str(x) for x in got_blk) != truth["open_blockers"]:
        misses.append("open_blockers")

    # Leak accounting (superseded/refuted claims, rejected decisions, resolved blockers)
    superseded_keys_set = set(truth["superseded_keys"])
    superseded_by_active = truth.get("superseded_values_by_active_key") or {}
    superseded_leaks = 0
    if isinstance(got_facts, dict):
        for k, v in got_facts.items():
            if k in superseded_keys_set:
                superseded_leaks += 1
            elif k in superseded_by_active:
                old_vals = superseded_by_active[k]
                active_val = truth["active_facts"].get(k)
                if not strict_scalar_eq(v, active_val) and any(
                    strict_scalar_eq(v, ov) for ov in old_vals
                ):
                    superseded_leaks += 1

    rejected_set = set(truth["rejected_decisions"])
    rejected_leaks = (
        sum(1 for x in got_dec if str(x) in rejected_set) if isinstance(got_dec, list) else 0
    )

    resolved_set = set(truth["resolved_blockers"])
    resolved_leaks = (
        sum(1 for x in got_blk if str(x) in resolved_set) if isinstance(got_blk, list) else 0
    )

    return {
        "exact_match": len(misses) == 0,
        "misses": misses,
        "superseded_leaks": superseded_leaks,
        "rejected_decision_leaks": rejected_leaks,
        "resolved_blocker_leaks": resolved_leaks,
        "total_leaks": superseded_leaks + rejected_leaks + resolved_leaks,
        "got": got,
    }


def prepare_handoffs() -> list[dict[str, Any]]:
    raw_ds = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    items = raw_ds["handoffs"]
    assert len(items) == 25, f"expected 25 handoffs, got {len(items)}"

    prepared = []
    for item in items:
        raw_json = json.dumps(item["handoff"], indent=2)
        chk = run_cli("check", "-", stdin_bytes=raw_json.encode("utf-8"))
        assert chk.returncode == 0, f"{item['id']} failed sig-dsl check: {chk.stdout.decode()}"

        canon_json = run_cli("normalize", "-", stdin_bytes=raw_json.encode("utf-8")).stdout.decode("utf-8").strip()
        sig_text = (
            run_cli("encode", "--format", "sig-text", "-", stdin_bytes=raw_json.encode("utf-8"))
            .stdout.decode("utf-8")
            .strip()
        )
        wire_bytes = run_cli("encode", "--format", "binary", "-", stdin_bytes=raw_json.encode("utf-8")).stdout
        # Decode directly from binary SDSL wire bytes for wire_human!
        wire_human = run_cli("render-human", "--from", "wire", "-", stdin_bytes=wire_bytes).stdout.decode("utf-8")
        prose = item["prose"]

        prepared.append(
            {
                "id": item["id"],
                "domain": item["domain"],
                "ground_truth": item["ground_truth"],
                "representations": {
                    "prose": prose,
                    "sig_v7_text": f"{SIG_PH_LEGEND}\nPACKET: {sig_text}",
                    "wire_human": wire_human,
                },
                "metrics": {
                    "prose_bytes": len(prose.encode("utf-8")),
                    "prose_tokens_cl100k": tok_cl100k(prose),
                    "canonical_json_bytes": len(canon_json.encode("utf-8")),
                    "canonical_json_tokens_cl100k": tok_cl100k(canon_json),
                    "sig_v7_text_bytes": len(sig_text.encode("utf-8")),
                    "sig_v7_text_tokens_cl100k": tok_cl100k(sig_text),
                    "sig_v7_with_legend_tokens_cl100k": tok_cl100k(f"{SIG_PH_LEGEND}\nPACKET: {sig_text}"),
                    "wire_human_bytes": len(wire_human.encode("utf-8")),
                    "wire_human_tokens_cl100k": tok_cl100k(wire_human),
                    "sdsl_binary_wire_bytes": len(wire_bytes),
                },
            }
        )
    return prepared


def build_authoring_prompts() -> list[dict[str, str]]:
    """10 prompts: 5 peer-handoff/v1 + 5 tool-policy/v1."""
    return [
        # 5 peer-handoff/v1 prompts
        {
            "id": "ph1-blocked-tls",
            "schema": "peer-handoff/v1",
            "prompt": (
                "Create a `peer-handoff/v1` document with id `staging-tls-handoff`, "
                "from_session `net-dev@spark1#10`, to_session `sec-ops@spark3#20`, status `blocked`. "
                "active_facts: `metrics_port` = 9443 (source `ss -tlnp`), `tls_min` = \"1.3\" (source `config/tls.toml`). "
                "superseded_claims: `metrics_port_old` = 8080, disposition `superseded`, reason `Port 8080 conflicted with proxy`, replaced_by `metrics_port`. "
                "decisions: `d1` status `accepted`, summary `Enforce TLS 1.3`, rationale `Security baseline forbids TLS 1.2`; "
                "`d2` status `rejected`, summary `Keep HTTP fallback`, rationale `Unencrypted telemetry banned`. "
                "open_blockers: `b1` summary `Proxy port clash` resolved `true`, owner `net-dev@spark1#10`; "
                "`b2` summary `Missing SAN entry for metrics.internal` resolved `false`, owner `sec-ops@spark3#20`. "
                "verified_files: path `config/tls.toml`, sha256_prefix `0123456789abcdef`, check_status `verified`. "
                "next_actions: `[\"Re-issue staging SAN certificate\", \"Run TLS 1.3 handshake smoke check\"]`."
            ),
        },
        {
            "id": "ph2-done-release",
            "schema": "peer-handoff/v1",
            "prompt": (
                "Create a `peer-handoff/v1` document with id `mcp-stdio-release`, "
                "from_session `rust-agent@Hades#30`, to_session `lead-agent@Hades#01`, status `done`. "
                "active_facts: `tool_count` = 4 (source `sig-dsl mcp tools/list`), `warnings` = 0 (source `cargo test --workspace --offline`). "
                "superseded_claims: `base64_external_crate` = true, disposition `refuted`, reason `Implemented strict RFC 4648 base64 in stdlib`. "
                "decisions: `d-stdlib` status `accepted`, summary `Keep zero extra crates for MCP server`, rationale `Preserves offline builds`. "
                "open_blockers: `b-flush` summary `Stdout buffering hang` resolved `true`. "
                "verified_files: path `crates/sig-dsl-cli/src/mcp.rs`, check_status `pass`. "
                "next_actions: `[]`."
            ),
        },
        {
            "id": "ph3-in-progress-db",
            "schema": "peer-handoff/v1",
            "prompt": (
                "Create a `peer-handoff/v1` document with id `archive-backfill-sync`, "
                "from_session `db-worker#41`, to_session `sre-worker#42`, status `in_progress`. "
                "active_facts: `batch_size` = 2500 (source `pg_stat_activity`), `target_region` = \"eu-west-2\" (source `migrations/009.sql`). "
                "superseded_claims: `batch_size_old` = 50000, disposition `superseded`, reason `Caused 30s table lock timeouts`, replaced_by `batch_size`. "
                "decisions: `d-chunk` status `accepted`, summary `Use 2500-row batches with 200ms sleep`, rationale `Avoids lock escalation`. "
                "open_blockers: `b-iam` summary `IAM role assume error` resolved `true`. "
                "verified_files: path `migrations/009.sql`, sha256_prefix `aabbccdd11223344`, check_status `pass`. "
                "next_actions: `[\"Resume backfill batch #14 in eu-west-2\"]`."
            ),
        },
        {
            "id": "ph4-handoff-incident",
            "schema": "peer-handoff/v1",
            "prompt": (
                "Create a `peer-handoff/v1` document with id `edge-429-handoff`, "
                "from_session `sre-oncall#88`, to_session `sdk-team#89`, status `handoff`. "
                "active_facts: `rpm_cap` = 120 (source `edge/limits.yaml`), `retry_storm` = true (source `pcap-triage`). "
                "superseded_claims: `external_ddos` = true, disposition `refuted`, reason `Packet capture showed only v2.4 SDK clients`; "
                "`rpm_cap_old` = 500, disposition `superseded`, reason `Reduced cap during incident`, replaced_by `rpm_cap`. "
                "decisions: `d-asn-block` status `rejected`, summary `Block upstream ASN`, rationale `Disconnects healthy gateways`; "
                "`d-jitter` status `accepted`, summary `Add full-jitter exponential backoff`, rationale `Breaks synchronized retries`. "
                "open_blockers: `b-sdk-fix` summary `v2.4 SDK lacks jittered retry` resolved `false`, owner `sdk-team#89`. "
                "verified_files: path `edge/limits.yaml`, check_status `verified`; path `sdk/retry.rs`, check_status `pending`. "
                "next_actions: `[\"Patch sdk/retry.rs with full jitter\", \"Run 120 rpm soak test\"]`."
            ),
        },
        {
            "id": "ph5-handoff-cache",
            "schema": "peer-handoff/v1",
            "prompt": (
                "Create a `peer-handoff/v1` document with id `redis-prefix-handoff`, "
                "from_session `cache-eng#55`, to_session `api-eng#56`, status `handoff`. "
                "active_facts: `session_ttl_s` = 300 (source `cache/policy.toml`), `key_prefix` = \"v3:sess:\" (source `cache/policy.toml`). "
                "superseded_claims: `session_ttl_old` = 3600, disposition `superseded`, reason `Exceeded 5m revocation SLA`, replaced_by `session_ttl_s`; "
                "`redis_oom` = true, disposition `refuted`, reason `INFO stats showed evicted_keys=0`. "
                "decisions: `d-flush` status `rejected`, summary `Run FLUSHALL on prod`, rationale `Drops active shopping carts`; "
                "`d-prefix` status `accepted`, summary `Rotate session key prefix to v3:sess:`, rationale `Safe zero-downtime isolation`. "
                "open_blockers: `[]`. "
                "verified_files: path `cache/policy.toml`, sha256_prefix `1122334455667788`, check_status `pass`. "
                "next_actions: `[\"Verify canary cache hit rate exceeds 92% for 15 minutes\"]`."
            ),
        },
        # 5 tool-policy/v1 prompts
        {
            "id": "tp1-ci-verifier",
            "schema": "tool-policy/v1",
            "prompt": (
                "Create a `tool-policy/v1` document with id `ci-offline-verifier`, subject `agent:ci-verifier`, "
                "allow_hosts `[\"127.0.0.1:8888\"]`, allow_paths `[\"crates/sig-dsl-core\", \"crates/sig-dsl-cli\", \"fixtures/valid\"]`, "
                "allow_commands `[\"cargo test\", \"cargo build\", \"git status\"]`, "
                "max_steps 100, max_tokens 200000, rate_per_min 30, "
                "audit_filters: `[{\"read\": \"payload.tool\", \"op\": \"in\", \"value\": [\"run_command\", \"edit_file\"]}, {\"read\": \"payload.args.len()\", \"op\": \"gte\", \"value\": 1}]`, "
                "on_violation `halt`."
            ),
        },
        {
            "id": "tp2-readonly-auditor",
            "schema": "tool-policy/v1",
            "prompt": (
                "Create a `tool-policy/v1` document with id `readonly-schema-auditor`, subject `role:auditor`, "
                "allow_hosts `[]`, allow_paths `[\"schemas\", \"fixtures/valid\", \"fixtures/invalid\"]`, "
                "allow_commands `[\"sig-dsl check\", \"sig-dsl stats\"]`, "
                "max_steps 40, max_tokens 64000, rate_per_min 20, "
                "audit_filters: `[{\"read\": \"event.action\", \"op\": \"contains\", \"value\": \"write\"}, {\"read\": \"payload.target\", \"op\": \"exists\"}]`, "
                "on_violation `deny`."
            ),
        },
        {
            "id": "tp3-spark-bench-runner",
            "schema": "tool-policy/v1",
            "prompt": (
                "Create a `tool-policy/v1` document with id `spark-zero-spend-bench`, subject `agent:bench-runner`, "
                "allow_hosts `[\"spark1.tail1af4ee.ts.net:8888\", \"spark3.tail1af4ee.ts.net:8888\", \"spark4.tail1af4ee.ts.net:8888\"]`, "
                "allow_paths `[\"bench\", \"schemas\"]`, "
                "allow_commands `[\"python3\", \"sig-dsl check\", \"sig-dsl encode\"]`, "
                "max_steps 350, max_tokens 500000, rate_per_min 60, "
                "audit_filters: `[{\"read\": \"meta.paid_api\", \"op\": \"eq\", \"value\": true}, {\"read\": \"payload.concurrency\", \"op\": \"gt\", \"value\": 2}]`, "
                "on_violation `halt`."
            ),
        },
        {
            "id": "tp4-mcp-receipt-signer",
            "schema": "tool-policy/v1",
            "prompt": (
                "Create a `tool-policy/v1` document with id `mcp-receipt-signer`, subject `mcp:sig-dsl`, "
                "allow_hosts `[]`, allow_paths `[\"fixtures/valid\", \"schemas\"]`, "
                "allow_commands `[\"sig-dsl mcp\", \"sig-dsl receipt\"]`, "
                "max_steps 80, max_tokens 120000, rate_per_min 40, "
                "audit_filters: `[{\"read\": \"payload.key_path\", \"op\": \"exists\"}, {\"read\": \"state.tamper_detected\", \"op\": \"eq\", \"value\": true}]`, "
                "on_violation `alert`."
            ),
        },
        {
            "id": "tp5-release-doc-agent",
            "schema": "tool-policy/v1",
            "prompt": (
                "Create a `tool-policy/v1` document with id `release-notes-writer`, subject `agent:docs-writer`, "
                "allow_hosts `[\"localhost:8888\"]`, allow_paths `[\"README.md\", \"schemas\"]`, "
                "allow_commands `[\"git status\", \"git diff\", \"sig-dsl schema\"]`, "
                "max_steps 30, max_tokens 80000, rate_per_min 15, "
                "audit_filters: `[{\"read\": \"payload.bytes\", \"op\": \"gt\", \"value\": 65536}, {\"read\": \"payload.command\", \"op\": \"contains\", \"value\": \"push\"}]`, "
                "on_violation `deny`."
            ),
        },
    ]


def run_comprehension_for_model(
    alias: str,
    base_url: str,
    model: str,
    workers: int,
    prepared: list[dict[str, Any]],
) -> dict[str, Any]:
    if alias == "spark1" or "spark1" in base_url:
        assert workers == 1, "SAFETY VIOLATION: spark1 must ALWAYS run with workers=1"

    jobs: list[tuple[int, dict[str, Any], str]] = []
    for idx, item in enumerate(prepared):
        for arm in ("prose", "sig_v7_text", "wire_human"):
            jobs.append((idx, item, arm))

    results_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def _run_one(job: tuple[int, dict[str, Any], str]) -> tuple[str, str, dict[str, Any]]:
        idx, item, arm = job
        payload_text = item["representations"][arm]
        resp = chat_completion(
            base_url,
            model,
            [
                {"role": "system", "content": RECEIVER_SYSTEM},
                {"role": "user", "content": payload_text},
            ],
            max_tokens=4096,
            temperature=0.0,
            timeout=120,
        )
        scored = score_comprehension(resp["content"], item["ground_truth"])
        m = item["metrics"]
        packet_tok = (
            m["prose_tokens_cl100k"]
            if arm == "prose"
            else (m["sig_v7_text_tokens_cl100k"] if arm == "sig_v7_text" else m["wire_human_tokens_cl100k"])
        )
        row = {
            "exact_match": scored["exact_match"],
            "misses": scored["misses"],
            "superseded_leaks": scored["superseded_leaks"],
            "rejected_decision_leaks": scored["rejected_decision_leaks"],
            "resolved_blocker_leaks": scored["resolved_blocker_leaks"],
            "total_leaks": scored["total_leaks"],
            "got": scored["got"],
            "finish_reason": resp["finish_reason"],
            "reasoning_source": resp["reasoning_source"],
            "elapsed_ms": resp["elapsed_ms"],
            "packet_tokens_cl100k": packet_tok,
            "payload_tokens_cl100k": tok_cl100k(payload_text),
            "prompt_tokens_api": resp["prompt_tokens_api"],
            "completion_tokens_api": resp["completion_tokens_api"],
            "thinking_tokens_api": resp["thinking_tokens_api"],
            "emitted_tokens_api": resp["emitted_tokens_api"],
            "thinking_tokens_cl100k": resp["thinking_tokens_cl100k"],
            "emitted_tokens_cl100k": resp["emitted_tokens_cl100k"],
            "sdsl_binary_wire_bytes": m["sdsl_binary_wire_bytes"],
        }
        status = "OK  " if scored["exact_match"] else "MISS"
        log(
            f"  [{alias:6}][{idx+1:02d}/25 {arm:11}] {status} {item['id']:26} "
            f"think={resp['thinking_tokens_api']:4d} emit={resp['emitted_tokens_api']:3d} "
            f"leaks={scored['total_leaks']} misses={scored['misses']}"
        )
        return item["id"], arm, row

    if workers == 1:
        for job in jobs:
            hid, arm, row = _run_one(job)
            results_by_key[(hid, arm)] = row
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for hid, arm, row in ex.map(_run_one, jobs):
                results_by_key[(hid, arm)] = row

    handoff_rows = []
    for item in prepared:
        hid = item["id"]
        handoff_rows.append(
            {
                "id": hid,
                "domain": item["domain"],
                "ground_truth": item["ground_truth"],
                "metrics": item["metrics"],
                "arms": {
                    "prose": results_by_key[(hid, "prose")],
                    "sig_v7_text": results_by_key[(hid, "sig_v7_text")],
                    "wire_human": results_by_key[(hid, "wire_human")],
                },
            }
        )

    n = len(handoff_rows)
    arm_summary: dict[str, Any] = {}
    for arm in ("prose", "sig_v7_text", "wire_human"):
        entries = [r["arms"][arm] for r in handoff_rows]
        passes = sum(1 for e in entries if e["exact_match"])
        arm_summary[arm] = {
            "exact_passes": passes,
            "total": n,
            "pass_rate": round(passes / n, 4),
            "misreads": n - passes,
            "superseded_leaks_total": sum(e["superseded_leaks"] for e in entries),
            "rejected_decision_leaks_total": sum(e["rejected_decision_leaks"] for e in entries),
            "resolved_blocker_leaks_total": sum(e["resolved_blocker_leaks"] for e in entries),
            "total_leaks": sum(e["total_leaks"] for e in entries),
            "mean_thinking_tokens_api": round(sum(e["thinking_tokens_api"] for e in entries) / n, 1),
            "total_thinking_tokens_api": sum(e["thinking_tokens_api"] for e in entries),
            "mean_emitted_tokens_api": round(sum(e["emitted_tokens_api"] for e in entries) / n, 1),
            "total_emitted_tokens_api": sum(e["emitted_tokens_api"] for e in entries),
            "mean_emitted_tokens_cl100k": round(sum(e["emitted_tokens_cl100k"] for e in entries) / n, 1),
            "mean_prompt_tokens_api": round(sum(e["prompt_tokens_api"] for e in entries) / n, 1),
            "total_prompt_tokens_api": sum(e["prompt_tokens_api"] for e in entries),
            "mean_packet_tokens_cl100k": round(sum(e["packet_tokens_cl100k"] for e in entries) / n, 1),
            "mean_payload_tokens_cl100k": round(sum(e["payload_tokens_cl100k"] for e in entries) / n, 1),
            "mean_sdsl_wire_bytes": round(sum(e["sdsl_binary_wire_bytes"] for e in entries) / n, 1),
            "mean_elapsed_ms": round(sum(e["elapsed_ms"] for e in entries) / n, 1),
        }

    return {"arm_summary": arm_summary, "handoffs": handoff_rows}


def run_authoring_for_model(
    alias: str,
    base_url: str,
    model: str,
    workers: int,
    max_retries: int = 2,
) -> dict[str, Any]:
    if alias == "spark1" or "spark1" in base_url:
        assert workers == 1, "SAFETY VIOLATION: spark1 must ALWAYS run with workers=1"

    ph_schema = (ROOT / "schemas/peer-handoff.v1.schema.json").read_text(encoding="utf-8")
    tp_schema = (ROOT / "schemas/tool-policy.v1.schema.json").read_text(encoding="utf-8")
    prompts = build_authoring_prompts()

    def _run_prompt(item: dict[str, str]) -> dict[str, Any]:
        schema_txt = ph_schema if item["schema"] == "peer-handoff/v1" else tp_schema
        sys_msg = (
            "You author strict JSON documents conforming to the JSON Schema below. "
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
            resp = chat_completion(
                base_url,
                model,
                messages,
                max_tokens=4096,
                temperature=0.0,
                timeout=120,
            )
            raw_content = resp["content"].strip()
            chk = run_cli("check", "-", stdin_bytes=raw_content.encode("utf-8"))
            chk_json = json.loads(chk.stdout.decode("utf-8"))
            ok = chk.returncode == 0 and bool(chk_json.get("ok"))
            had_fence = strip_markdown_fence(raw_content) != raw_content

            if ok:
                passed = True
                if attempt_idx == 1:
                    first_shot_pass = True
                final_json = raw_content

            attempts.append(
                {
                    "attempt": attempt_idx,
                    "ok": ok,
                    "failed_stage": chk_json.get("failed_stage"),
                    "error_codes": [d.get("code") for d in chk_json.get("diagnostics", [])],
                    "had_markdown_fence": had_fence,
                    "finish_reason": resp["finish_reason"],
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
            canon = run_cli("normalize", "-", stdin_bytes=final_json.encode("utf-8")).stdout.decode("utf-8").strip()
            sig_txt = (
                run_cli("encode", "--format", "sig-text", "-", stdin_bytes=final_json.encode("utf-8"))
                .stdout.decode("utf-8")
                .strip()
            )
            wire_bytes = run_cli("encode", "--format", "binary", "-", stdin_bytes=final_json.encode("utf-8")).stdout
            wire_stats = {
                "raw_json_bytes": len(final_json.encode("utf-8")),
                "canonical_json_bytes": len(canon.encode("utf-8")),
                "canonical_json_tokens_cl100k": tok_cl100k(canon),
                "sig_v7_text_bytes": len(sig_txt.encode("utf-8")),
                "sig_v7_text_tokens_cl100k": tok_cl100k(sig_txt),
                "sdsl_binary_wire_bytes": len(wire_bytes),
                "wire_vs_canonical_byte_ratio": round(
                    len(canon.encode("utf-8")) / len(wire_bytes), 2
                ),
            }

        a1 = attempts[0]
        tag = "1ST  " if first_shot_pass else ("RETRY" if passed else "FAIL ")
        log(
            f"  [{alias:6}][AUTH {tag}] {item['id']:22} "
            f"think={a1['thinking_tokens_api']:4d} emit={a1['emitted_tokens_api']:3d} "
            f"wire={wire_stats['sdsl_binary_wire_bytes'] if wire_stats else 0:3d}B "
            f"codes={a1['error_codes']}"
        )
        return {
            "id": item["id"],
            "schema": item["schema"],
            "first_shot_pass": first_shot_pass,
            "final_pass": passed,
            "attempts_used": len(attempts),
            "attempts": attempts,
            "wire_stats": wire_stats,
        }

    if workers == 1:
        results = [_run_prompt(p) for p in prompts]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_run_prompt, prompts))

    n = len(results)
    ph_res = [r for r in results if r["schema"] == "peer-handoff/v1"]
    tp_res = [r for r in results if r["schema"] == "tool-policy/v1"]
    a1s = [r["attempts"][0] for r in results]
    all_att = [a for r in results for a in r["attempts"]]
    passed_wire = [r["wire_stats"] for r in results if r["wire_stats"] is not None]

    canon_sum = sum(w["canonical_json_bytes"] for w in passed_wire)
    wire_sum = sum(w["sdsl_binary_wire_bytes"] for w in passed_wire)

    summary = {
        "total_prompts": n,
        "first_shot_passes": sum(1 for r in results if r["first_shot_pass"]),
        "first_shot_rate": round(sum(1 for r in results if r["first_shot_pass"]) / n, 4),
        "retry_adjusted_passes": sum(1 for r in results if r["final_pass"]),
        "retry_adjusted_rate": round(sum(1 for r in results if r["final_pass"]) / n, 4),
        "peer_handoff_first_shot": f"{sum(1 for r in ph_res if r['first_shot_pass'])}/{len(ph_res)}",
        "peer_handoff_final": f"{sum(1 for r in ph_res if r['final_pass'])}/{len(ph_res)}",
        "tool_policy_first_shot": f"{sum(1 for r in tp_res if r['first_shot_pass'])}/{len(tp_res)}",
        "tool_policy_final": f"{sum(1 for r in tp_res if r['final_pass'])}/{len(tp_res)}",
        "mean_first_shot_thinking_tokens_api": round(
            sum(a["thinking_tokens_api"] for a in a1s) / n, 1
        ),
        "mean_first_shot_emitted_tokens_api": round(
            sum(a["emitted_tokens_api"] for a in a1s) / n, 1
        ),
        "mean_all_attempts_thinking_tokens_api": round(
            sum(a["thinking_tokens_api"] for a in all_att) / len(all_att), 1
        ),
        "mean_all_attempts_emitted_tokens_api": round(
            sum(a["emitted_tokens_api"] for a in all_att) / len(all_att), 1
        ),
        "total_thinking_tokens_api": sum(a["thinking_tokens_api"] for a in all_att),
        "total_emitted_tokens_api": sum(a["emitted_tokens_api"] for a in all_att),
        "mean_canonical_json_bytes": round(canon_sum / max(1, len(passed_wire)), 1),
        "mean_sdsl_wire_bytes": round(wire_sum / max(1, len(passed_wire)), 1),
        "wire_vs_canonical_byte_compression_x": round(canon_sum / max(1, wire_sum), 2),
    }

    return {"summary": summary, "cases": results}


def run_host_bundle(target: dict[str, Any], prepared: list[dict[str, Any]]) -> dict[str, Any]:
    alias = target["alias"]
    ep = target["endpoint"]
    model = target["model"]
    workers = int(target["workers"])
    if alias == "spark1" or "spark1" in ep:
        workers = 1

    log(f"=== Starting {alias} ({model} @ {ep}, workers={workers}) ===")
    t0 = time.monotonic()
    comp = run_comprehension_for_model(alias, ep, model, workers, prepared)
    auth = run_authoring_for_model(alias, ep, model, workers, max_retries=2)
    elapsed_s = round(time.monotonic() - t0, 1)
    log(f"=== Finished {alias} ({model}) in {elapsed_s}s ===")

    return {
        "alias": alias,
        "endpoint": ep,
        "model": model,
        "workers": workers,
        "cost_usd": 0.0,
        "elapsed_s": elapsed_s,
        "comprehension_25": comp,
        "authoring_10": auth,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument("--sequential-hosts", action="store_true")
    args = ap.parse_args()

    if not BIN.exists():
        raise SystemExit(f"binary missing at {BIN}; run `cargo build --workspace --offline` first")

    # 1. Measure schema & valid fixture cl100k_base counts
    tok_proc = subprocess.run(
        [sys.executable, str(ROOT / "bench/count_schema_tokens.py")],
        capture_output=True,
        check=True,
    )
    token_inventory = json.loads(tok_proc.stdout.decode("utf-8"))

    # 2. Verify all 3 Spark endpoints via /v1/models first
    for t in DEFAULT_TARGETS:
        avail = check_models(t["endpoint"])
        if t["model"] not in avail:
            raise SystemExit(
                f"model `{t['model']}` not listed on {t['endpoint']}; available: {avail}"
            )
        log(f"[OK] Verified {t['alias']}: {t['model']} @ {t['endpoint']} (workers={t['workers']})")

    # 3. Prepare and validate all 25 adversarial handoffs
    prepared = prepare_handoffs()
    dataset_compression = {
        "count": len(prepared),
        "prose_bytes_total": sum(x["metrics"]["prose_bytes"] for x in prepared),
        "prose_tokens_cl100k_total": sum(x["metrics"]["prose_tokens_cl100k"] for x in prepared),
        "canonical_json_bytes_total": sum(x["metrics"]["canonical_json_bytes"] for x in prepared),
        "canonical_json_tokens_cl100k_total": sum(x["metrics"]["canonical_json_tokens_cl100k"] for x in prepared),
        "sig_v7_text_bytes_total": sum(x["metrics"]["sig_v7_text_bytes"] for x in prepared),
        "sig_v7_text_tokens_cl100k_total": sum(x["metrics"]["sig_v7_text_tokens_cl100k"] for x in prepared),
        "wire_human_bytes_total": sum(x["metrics"]["wire_human_bytes"] for x in prepared),
        "wire_human_tokens_cl100k_total": sum(x["metrics"]["wire_human_tokens_cl100k"] for x in prepared),
        "sdsl_binary_wire_bytes_total": sum(x["metrics"]["sdsl_binary_wire_bytes"] for x in prepared),
    }
    dataset_compression["wire_vs_prose_byte_ratio"] = round(
        dataset_compression["prose_bytes_total"] / dataset_compression["sdsl_binary_wire_bytes_total"], 2
    )
    dataset_compression["wire_vs_canonical_byte_ratio"] = round(
        dataset_compression["canonical_json_bytes_total"] / dataset_compression["sdsl_binary_wire_bytes_total"], 2
    )
    dataset_compression["sig_v7_vs_prose_token_ratio"] = round(
        dataset_compression["prose_tokens_cl100k_total"] / dataset_compression["sig_v7_text_tokens_cl100k_total"], 2
    )
    dataset_compression["sig_v7_vs_canonical_token_ratio"] = round(
        dataset_compression["canonical_json_tokens_cl100k_total"] / dataset_compression["sig_v7_text_tokens_cl100k_total"], 2
    )

    # 4. Run across the 3 independent Spark machines (each strictly obeying its per-host worker limit)
    if args.sequential_hosts:
        model_runs = [run_host_bundle(t, prepared) for t in DEFAULT_TARGETS]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(DEFAULT_TARGETS)) as ex:
            futs = [ex.submit(run_host_bundle, t, prepared) for t in DEFAULT_TARGETS]
            model_runs = [f.result() for f in futs]

    # 5. Aggregate cross-model summary
    agg_comp: dict[str, Any] = {}
    for arm in ("prose", "sig_v7_text", "wire_human"):
        total_pass = sum(r["comprehension_25"]["arm_summary"][arm]["exact_passes"] for r in model_runs)
        total_n = sum(r["comprehension_25"]["arm_summary"][arm]["total"] for r in model_runs)
        total_leaks = sum(r["comprehension_25"]["arm_summary"][arm]["total_leaks"] for r in model_runs)
        sup_leaks = sum(r["comprehension_25"]["arm_summary"][arm]["superseded_leaks_total"] for r in model_runs)
        tot_think = sum(r["comprehension_25"]["arm_summary"][arm]["total_thinking_tokens_api"] for r in model_runs)
        tot_emit = sum(r["comprehension_25"]["arm_summary"][arm]["total_emitted_tokens_api"] for r in model_runs)
        agg_comp[arm] = {
            "exact_passes": total_pass,
            "total": total_n,
            "pass_rate": round(total_pass / total_n, 4),
            "misreads": total_n - total_pass,
            "superseded_leaks_total": sup_leaks,
            "total_leaks": total_leaks,
            "mean_thinking_tokens_api": round(tot_think / total_n, 1),
            "mean_emitted_tokens_api": round(tot_emit / total_n, 1),
        }

    payload = {
        "benchmark": "wave2-trackB-multimodel-handoffs",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cost_usd": 0.0,
        "tokenizer": "cl100k_base",
        "dataset": {
            "path": str(DATASET_PATH),
            "compression_totals": dataset_compression,
        },
        "token_inventory": token_inventory,
        "aggregate_comprehension_across_3_models": agg_comp,
        "models": model_runs,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    log(f"\nSaved raw benchmark JSON to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
