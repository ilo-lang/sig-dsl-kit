# `sig-dsl-kit`

Standalone Rust workspace combining `ilo-next`'s `SIG` v7 dual-render wire architecture with Struct's `SIL` declarative micro-DSL design and Zero `v0.13.0`'s external-key HMAC receipts.

## Design Thesis

1. **Familiar authoring layer, compact wire layer:** Agents author plain English-keyed JSON across four declarative schemas (`wake-gate/v1`, `handoff/v1`, `peer-handoff/v1`, and `tool-policy/v1`) that sit squarely inside off-the-shelf LLM priors. Compression happens deterministically in Rust after compilation (`SDSL` binary wire frames and `SIG` v7 positional text packets), never by forcing models to hand-assemble short-key legends.
2. **Strictly ordered 3-stage refusal (`Parse` -> `Schema` -> `Semantic`):** Every invalid input fails closed at the earliest applicable stage with stable structured JSON diagnostics (`DSL-P###`, `DSL-S###`, `DSL-M###`), RFC 6901 JSON Pointer path, message, and concrete `fix_hint`.
3. **Bounded non-executable read grammar (`read.rs`):** `read := root step*` where `root` is allowlisted (`event`, `payload`, `state`, `meta`), `step` is `.field`, `[0..1024]`, `.len()`, or `.exists()`, max depth 4. Reused across both `wake-gate/v1` predicates and `tool-policy/v1` `audit_filters`. Quotes, spaces, arbitrary calls, shell/Python syntax, dunder/prototype attributes, and chained terminals are refused at compile time.
4. **Canonical identity & dual-render wire (`normalize.rs`, `wire.rs`, `human.rs`):**
   - `dsl-normalized/1` SHA-256 `content_digest` strips non-semantic authoring metadata (`description`, `comment`) and explicit defaults, sorts keys and sets, and preserves typed numeric identity (`1` vs `1.0`, `0.0` vs `-0.0`).
   - `SDSL` binary frames carry `SDSL` magic, version byte, flags byte, 64-bit `encoding_id` (first 8 bytes of `SHA-256(schema_id)`), LEB128 varints, frame-local string dictionary deduplication, packed enums/bitmasks, and an IEEE CRC-32 trailer.
   - `render_human_from_wire()` reconstructs a deterministic, lossless Markdown projection directly from decoded binary wire bytes.
5. **External-key HMAC receipts (`receipt.rs`) & stdio MCP server (`sig-dsl mcp`):**
   - HMAC-SHA256 `receipt.json` binds `schema_version`, `schema_id`, `content_digest`, `wire_sha256`, `policy_digest`, and `timestamp_utc`. Keys must live outside the project/git root (`$SIG_DSL_RECEIPT_KEY` or `~/.ilo/sig-dsl-receipt.key` with `0600`/`0400` permissions); keys or symlinks resolving inside the project directory fail closed.
   - `sig-dsl mcp` exposes a pure-stdlib line-delimited JSON-RPC 2.0 stdio server (zero extra network crates) with 4 deterministic tools: `dsl_check`, `dsl_encode_and_sign`, `dsl_render_human`, and `dsl_verify_receipt`.

## Crate Layout

```text
sig-dsl-kit/
├── Cargo.toml
├── schemas/
│   ├── wake-gate.v1.schema.json     # 1,490 cl100k_base tokens (1,006 minified)
│   ├── handoff.v1.schema.json       # 1,696 cl100k_base tokens (1,093 minified)
│   ├── peer-handoff.v1.schema.json  # 1,770 cl100k_base tokens (1,190 minified)
│   └── tool-policy.v1.schema.json   # 1,314 cl100k_base tokens (  912 minified)
├── fixtures/
│   ├── valid/                       # 10 valid fixtures across all 4 schemas
│   └── invalid/cases.json           # 112 locked negative refusal vectors (16 parse, 26 schema, 70 semantic)
├── crates/
│   ├── sig-dsl-core/                # Compiler, read grammar, normaliser, wire/SIG codecs, human render, receipts
│   └── sig-dsl-cli/                 # `sig-dsl` binary + `sig-dsl mcp` JSON-RPC 2.0 stdio server
└── bench/
    ├── count_schema_tokens.py             # cl100k_base token & wire size audit
    ├── adversarial_handoffs_25.json       # 25 realistic adversarial peer-handoff/v1 scenarios + prose + rubrics
    ├── run_spark_bench.py                 # Wave 1 single-model Spark harness
    └── run_wave2_multimodel_bench.py      # Wave 2 3-model x 25-handoff + 10-prompt authoring benchmark ($0.00)
```

## CLI & MCP Usage

```bash
cargo build --workspace --offline
cargo test --workspace --offline

# 3-stage validation & schema inspection
./target/debug/sig-dsl check fixtures/valid/peer-handoff-mesh-sync.json
./target/debug/sig-dsl check fixtures/valid/tool-policy-sandbox-ci.json
./target/debug/sig-dsl schema peer-handoff
./target/debug/sig-dsl schema tool-policy

# Canonical normalisation, binary SDSL / SIG v7 codecs, and wire-decoded Markdown
./target/debug/sig-dsl normalize --digest-only fixtures/valid/peer-handoff-mesh-sync.json
./target/debug/sig-dsl encode --format binary fixtures/valid/peer-handoff-mesh-sync.json -o /tmp/ph.sdsl
./target/debug/sig-dsl decode --format binary /tmp/ph.sdsl --pretty
./target/debug/sig-dsl render-human --from wire /tmp/ph.sdsl

# Safe bounded read evaluator
./target/debug/sig-dsl eval-read 'payload.tags.len()' --data <(echo '{"payload":{"tags":["a","b"]}}')

# External-key HMAC receipts (key must live outside this repo with 0600 perms)
./target/debug/sig-dsl receipt sign fixtures/valid/tool-policy-sandbox-ci.json \
  --wire /tmp/tp.sdsl -o /tmp/receipt.json --key-file ~/.ilo/sig-dsl-receipt.key
./target/debug/sig-dsl receipt verify /tmp/receipt.json \
  --source fixtures/valid/tool-policy-sandbox-ci.json --wire /tmp/tp.sdsl --key-file ~/.ilo/sig-dsl-receipt.key

# Start pure-stdlib JSON-RPC 2.0 stdio MCP server
./target/debug/sig-dsl mcp
```

See [docs/peer-bus-handoff-workflow.md](docs/peer-bus-handoff-workflow.md) for wiring `sig-dsl mcp` (`peer-handoff/v1`) and `ilo mcp` (`ilo_sandbox_run`) into live multi-agent `peer-bus` workflows.

## Wave 2 Multi-Model Adversarial Benchmark ($0.00 on Spark, 2026-12-19)

Measured at `$0.00` spend (`temperature=0`) across 3 Spark reasoning models (`DeepSeek-V4.1-Flash-1214` on `spark1` with `workers=1`, `Qwen4-35B-FP8` on `spark3` with `workers=2`, `Inkling-2-Mini` on `spark4` with `workers=1`); raw results saved to `../research/wave2-trackB-multimodel-handoffs-2026-12-19.json`:

### Part 1 — Comprehension & Thinking-Token Study (`N = 25` adversarial `peer-handoff/v1` handoffs × 3 representations × 3 models)

Dataset totals (`N = 25`): Prose `26,459 B` (`7,417 cl100k` tok; mean `296.7`) | Canonical JSON `36,728 B` (`9,483` tok; mean `379.3`) | `SIG` v7 text `22,722 B` (`6,474` tok; mean `259.0` — `1.15×` smaller than prose, `1.46×` smaller than canonical JSON) | `wire_human` Markdown `32,753 B` (`10,202` tok; mean `408.1`) | **`SDSL` binary wire `18,111 B` (mean `724.4 B` — `2.03×` smaller than canonical JSON, `1.46×` smaller than prose)**.

| Model | Representation | Exact Pass | Misreads / Leaks | Mean Thinking Tok (API) | Mean Emitted Tok (API) | Mean Prompt Tok (API) |
|---|---|---:|---:|---:|---:|---:|
| `DeepSeek-V4.1-Flash-1214` (`spark1`) | `prose` | 23/25 (92.0%) | 2 / 2 | 551.0 | 53.7 | 521.6 |
| `DeepSeek-V4.1-Flash-1214` (`spark1`) | `sig_v7_text` | **25/25 (100.0%)** | **0 / 0** | 125.9 (`4.38×` less) | 53.0 | 679.1 |
| `DeepSeek-V4.1-Flash-1214` (`spark1`) | `wire_human` | **25/25 (100.0%)** | **0 / 0** | **77.0 (`7.16×` less)** | 53.0 | 640.6 |
| `Qwen4-35B-FP8` (`spark3`) | `prose` | 25/25 (100.0%) | 0 / 0 | 173.6 | 57.7 | 520.5 |
| `Qwen4-35B-FP8` (`spark3`) | `sig_v7_text` | **25/25 (100.0%)** | **0 / 0** | 89.4 (`1.94×` less) | 49.2 | 648.6 |
| `Qwen4-35B-FP8` (`spark3`) | `wire_human` | **25/25 (100.0%)** | **0 / 0** | **50.1 (`3.47×` less)** | 55.6 | 638.1 |
| `Inkling-2-Mini` (`spark4`) | `prose` | 20/25 (80.0%) | 5 / 5 | 1,242.6 | 101.3 | 573.1 |
| `Inkling-2-Mini` (`spark4`) | `sig_v7_text` | **25/25 (100.0%)** | **0 / 0** | 819.1 (`1.52×` less) | 80.8 | 837.2 |
| `Inkling-2-Mini` (`spark4`) | `wire_human` | **25/25 (100.0%)** | **0 / 0** | **313.8 (`3.96×` less)** | 97.8 | 696.7 |
| **All 3 Models Pooled (`N = 75`)** | `prose` | 68/75 (90.7%) | 7 / 7 | 655.7 | 70.9 | — |
| **All 3 Models Pooled (`N = 75`)** | `sig_v7_text` | **75/75 (100.0%)** | **0 / 0** | 344.8 (`1.90×` less) | 61.0 | — |
| **All 3 Models Pooled (`N = 75`)** | `wire_human` | **75/75 (100.0%)** | **0 / 0** | **147.0 (`4.46×` less)** | 68.8 | — |

### Part 2 — Untrained Authoring Study (`N = 10`: 5 `peer-handoff/v1` + 5 `tool-policy/v1`, max 2 retries)

| Model | First-Shot Valid | Retry-Adjusted Valid | Mean Thinking Tok (API) | Mean Emitted Tok (API) | Mean `SDSL` Wire vs Canonical JSON |
|---|---:|---:|---:|---:|---:|
| `DeepSeek-V4.1-Flash-1214` (`spark1`) | **10/10 (100%)** (`5/5` ph, `5/5` tp) | **10/10 (100%)** | 145.6 | 212.2 | `304.2 B` vs `691.9 B` (**2.27×**) |
| `Qwen4-35B-FP8` (`spark3`) | **10/10 (100%)** (`5/5` ph, `5/5` tp) | **10/10 (100%)** | 153.1 | 223.4 | `304.2 B` vs `691.9 B` (**2.27×**) |
| `Inkling-2-Mini` (`spark4`) | **10/10 (100%)** (`5/5` ph, `5/5` tp) | **10/10 (100%)** | 1,215.7 | 429.4 | `304.2 B` vs `691.9 B` (**2.27×**) |
