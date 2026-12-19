# `sig-dsl-kit`

Standalone Rust workspace combining `ilo-next`'s `SIG` v7 dual-render wire architecture with Struct's `SIL` declarative micro-DSL design and Zero `v0.13.0`'s external-key HMAC receipts.

## Design Thesis

1. **Familiar authoring layer, compact wire layer:** Agents author plain English-keyed JSON (`wake-gate/v1` policy rules and `handoff/v1` peer packets) that sits inside off-the-shelf LLM priors. Compression happens deterministically in Rust after compilation (`SDSL` binary wire frames and `SIG` v7 positional text packets), never by forcing models to hand-assemble short-key legends.
2. **Strictly ordered 3-stage refusal (`Parse` -> `Schema` -> `Semantic`):** Every invalid input fails closed at the earliest applicable stage with stable structured JSON diagnostics (`DSL-P###`, `DSL-S###`, `DSL-M###`), RFC 6901 JSON Pointer path, message, and concrete `fix_hint`.
3. **Bounded non-executable read grammar (`read.rs`):** `read := root step*` where `root` is allowlisted (`event`, `payload`, `state`, `meta`), `step` is `.field`, `[0..1024]`, `.len()`, or `.exists()`, max depth 4. Quotes, spaces, arbitrary calls, shell/Python syntax, dunder/prototype attributes, and chained terminals are refused at compile time.
4. **Canonical identity & dual-render wire (`normalize.rs`, `wire.rs`, `human.rs`):**
   - `dsl-normalized/1` SHA-256 `content_digest` strips non-semantic authoring metadata (`description`, `comment`) and explicit defaults, sorts keys and sets, and preserves typed numeric identity (`1` vs `1.0`, `0.0` vs `-0.0`).
   - `SDSL` binary frames carry `SDSL` magic, version byte, flags byte, 64-bit `encoding_id` (first 8 bytes of `SHA-256(schema_id)`), LEB128 varints, frame-local string dictionary deduplication, packed enums/bitmasks, and an IEEE CRC-32 trailer.
   - `render_human()` reconstructs a deterministic, lossless Markdown projection directly from decoded binary wire bytes.
5. **External-key HMAC receipts (`receipt.rs`):** HMAC-SHA256 `receipt.json` binds `schema_version`, `schema_id`, `content_digest`, `wire_sha256`, `policy_digest`, and `timestamp_utc`. Keys must live outside the project/git root (`$SIG_DSL_RECEIPT_KEY` or `~/.ilo/sig-dsl-receipt.key` with `0600`/`0400` permissions); keys or symlinks resolving inside the project directory fail closed.

## Crate Layout

```text
sig-dsl-kit/
├── Cargo.toml
├── schemas/
│   ├── wake-gate.v1.schema.json   # 1,490 cl100k_base tokens (1,006 minified)
│   └── handoff.v1.schema.json     # 1,696 cl100k_base tokens (1,093 minified)
├── fixtures/
│   ├── valid/                     # 6 valid fixtures (3 wake-gate/v1, 3 handoff/v1)
│   └── invalid/cases.json         # 71 locked negative refusal vectors (14 parse, 16 schema, 41 semantic)
├── crates/
│   ├── sig-dsl-core/              # Compiler, read grammar, normaliser, wire/SIG codecs, human render, receipts
│   └── sig-dsl-cli/               # `sig-dsl` binary
└── bench/
    ├── count_schema_tokens.py     # cl100k_base token & wire size audit
    └── run_spark_bench.py         # Live $0 Spark untrained-model benchmark
```

## CLI Usage

```bash
cargo build --workspace
cargo test --workspace

# 3-stage validation
./target/debug/sig-dsl check fixtures/valid/wake-gate-motion-alert.json

# Canonical normalisation & digest
./target/debug/sig-dsl normalize --digest-only fixtures/valid/handoff-build-triage.json

# Encode to binary SDSL wire or SIG v7 compact text, then decode & render human view
./target/debug/sig-dsl encode --format binary fixtures/valid/handoff-build-triage.json -o /tmp/handoff.sdsl
./target/debug/sig-dsl decode --format binary /tmp/handoff.sdsl --pretty
./target/debug/sig-dsl render-human --from wire /tmp/handoff.sdsl

# Safe bounded read evaluator
./target/debug/sig-dsl eval-read 'payload.tags.len()' --data <(echo '{"payload":{"tags":["a","b"]}}')

# Print schemas & byte/size stats
./target/debug/sig-dsl schema wake-gate
./target/debug/sig-dsl stats fixtures/valid/handoff-build-triage.json

# External-key HMAC receipts (key must live outside this repo with 0600 perms)
./target/debug/sig-dsl receipt sign fixtures/valid/handoff-build-triage.json \
  --wire /tmp/handoff.sdsl -o /tmp/receipt.json --key-file ~/.ilo/sig-dsl-receipt.key
./target/debug/sig-dsl receipt verify /tmp/receipt.json \
  --source fixtures/valid/handoff-build-triage.json --wire /tmp/handoff.sdsl --key-file ~/.ilo/sig-dsl-receipt.key
```

## Live Untrained Model Benchmark ($0 on Spark, 2026-12-19)

Measured on untrained `Qwen4-35B-FP8` (`http://spark3.tail1af4ee.ts.net:8888/v1`, `$0.00` spend); raw results saved to `../research/track3-sig-dsl-bench-2026-12-19.json`:

- **Zero-shot authoring (10 prompts: 5 `wake-gate/v1`, 5 `handoff/v1`):** **10/10 (100%) first-shot valid** (`5/5` wake-gate, `5/5` handoff), 0 retries needed; total 1,963 thinking tokens vs 2,543 emitted API tokens (2,337 `cl100k_base` emitted; 180.2 avg canonical JSON tokens); average binary wire size **323.3 B** vs **691.8 B** canonical JSON (**2.14×** byte compression; **3.20×–3.57×** on `wake-gate/v1` rules).
- **Adversarial handoff ambiguity & compression (3 tricky handoffs with superseded/refuted facts, rejected decisions, and mixed open/resolved blockers):**
  - **Compression vs equivalent English prose:** `SDSL` binary wire **2.52× smaller in bytes** (1,560 B vs 3,935 B); `SIG` v7 compact text **1.65× fewer `cl100k_base` tokens** (620 vs 1,023; 1.48× fewer than canonical JSON's 919).
  - **Receiver comprehension:** English prose **2/3 exact (1 misread)** using 1,446 thinking tokens; `SIG` v7 text **3/3 exact (0 misreads)** using 1,304 thinking tokens (and fewer total prompt tokens even with the legend included); wire-decoded `render-human` Markdown **3/3 exact (0 misreads)** using **624 thinking tokens** (**2.3× less reasoning** than prose).
