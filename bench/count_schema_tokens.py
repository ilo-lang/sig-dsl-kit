#!/usr/bin/env python3
"""Measure exact cl100k_base token counts and wire byte budgets for sig-dsl-kit."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tiktoken

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "debug" / "sig-dsl"
SCHEMA_CAP_TOKENS = 5500


def run_cli(*args: str, stdin_text: str | None = None) -> bytes:
    proc = subprocess.run(
        [str(BIN), *args],
        input=stdin_text.encode("utf-8") if stdin_text is not None else None,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def main() -> int:
    if not BIN.exists():
        print(f"error: binary not found at {BIN}; run `cargo build --workspace` first", file=sys.stderr)
        return 2

    enc = tiktoken.get_encoding("cl100k_base")

    schemas = {}
    for p in sorted((ROOT / "schemas").glob("*.json")):
        raw = p.read_text(encoding="utf-8")
        minified = json.dumps(json.loads(raw), separators=(",", ":"))
        tok_pretty = len(enc.encode(raw))
        tok_min = len(enc.encode(minified))
        assert tok_pretty <= SCHEMA_CAP_TOKENS, f"{p.name} exceeds {SCHEMA_CAP_TOKENS} tokens: {tok_pretty}"
        schemas[p.name] = {
            "bytes_pretty": len(raw.encode("utf-8")),
            "tokens_pretty_cl100k": tok_pretty,
            "bytes_minified": len(minified.encode("utf-8")),
            "tokens_minified_cl100k": tok_min,
            "under_5500_cap": tok_pretty <= SCHEMA_CAP_TOKENS,
        }

    fixtures = []
    for p in sorted((ROOT / "fixtures/valid").glob("*.json")):
        raw = p.read_text(encoding="utf-8")
        canon = run_cli("normalize", str(p)).decode("utf-8").strip()
        sig_text = run_cli("encode", "--format", "sig-text", str(p)).decode("utf-8").strip()
        wire_bytes = run_cli("encode", "--format", "binary", str(p))
        human = run_cli("render-human", "--from", "json", str(p)).decode("utf-8")
        fixtures.append(
            {
                "fixture": p.name,
                "schema_id": json.loads(raw)["schema"],
                "raw_pretty_bytes": len(raw.encode("utf-8")),
                "raw_pretty_tokens_cl100k": len(enc.encode(raw)),
                "canonical_json_bytes": len(canon.encode("utf-8")),
                "canonical_json_tokens_cl100k": len(enc.encode(canon)),
                "sig_v7_text_bytes": len(sig_text.encode("utf-8")),
                "sig_v7_text_tokens_cl100k": len(enc.encode(sig_text)),
                "sdsl_binary_wire_bytes": len(wire_bytes),
                "human_markdown_bytes": len(human.encode("utf-8")),
                "human_markdown_tokens_cl100k": len(enc.encode(human)),
                "wire_vs_canonical_byte_ratio": round(len(canon.encode("utf-8")) / len(wire_bytes), 2),
                "sig_text_vs_canonical_token_ratio": round(
                    len(enc.encode(canon)) / len(enc.encode(sig_text)), 2
                ),
            }
        )

    out = {"tokenizer": "cl100k_base", "schemas": schemas, "valid_fixtures": fixtures}
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
