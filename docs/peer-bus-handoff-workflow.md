# Using `sig-dsl mcp` + `peer-handoff/v1` Over `peer-bus`

`sig-dsl` encodes structured multi-agent handoffs into canonical `SDSL` binary wire frames, lossless human-readable Markdown (`wire_human`), and external-key HMAC-SHA256 receipts (`~/.ilo/sig-dsl-receipt.key`, `0600`).

Across 75 adversarial multi-agent handoffs on 3 reasoning models (`DeepSeek-V4.1-Flash-1214`, `Qwen4-35B-FP8`, `Inkling-2-Mini`), reading binary-decoded `wire_human` vs raw prose cut reasoning tokens by **4.46×** (`147.0` vs `655.7` pooled) and eliminated superseded-fact leaks (`75/75`, `0` misreads vs `68/75`, `7` leaks).

## Registered MCP Servers

Both stdio servers are installed locally with zero network dependencies:

- `sig-dsl`: `/Users/dan/.local/bin/sig-dsl mcp`
  - `dsl_check` — 3-stage deterministic refusal (`parse` → `schema` → `semantic`)
  - `dsl_encode_and_sign` — returns `sdsl_base64`, `sig_v7`, `wire_human`, `content_digest`, and `receipt`
  - `dsl_render_human` — lossless Markdown reconstruction directly from `sdsl_base64`
  - `dsl_verify_receipt` — verifies HMAC-SHA256 against external key (`~/.ilo/sig-dsl-receipt.key`)
- `ilo`: `/Users/dan/.local/bin/ilo mcp`
  - `ilo_sandbox_run` — sub-10ms zero-Docker `--sandbox --strict --max-steps` runner returning `stdout`, `#observe` records, and an external-key HMAC receipt (`~/.ilo/receipt.key`).

## Standard `peer-bus` Handoff Flow

1. **Author** a `peer-handoff/v1` JSON object separating verified `facts` from `superseded` claims, `decisions`, `blockers`, `artifacts`, and `next_actions`.
2. **Compile & sign** via `sig-dsl` MCP `dsl_encode_and_sign`:
   - Fails closed with structured JSON error codes + fix hints if any field is missing or malformed.
   - Emits `wire_human` (canonical Markdown projected strictly from the `SDSL` binary frame), `sdsl_base64`, and HMAC `receipt`.
3. **Send** over `peer-bus` (`peer_send`):
   - Put `wire_human` in the message body so receiving agents read the flat canonical view (lowest thinking tokens, zero prose ambiguity).
   - Attach `{ "schema": "peer-handoff/v1", "content_digest": ..., "sdsl_base64": ..., "receipt": ... }` in `peer_send`'s structured `data` payload (never include key material).
4. **Verify (optional / high-stakes)** on the receiving peer via `dsl_verify_receipt(receipt, sdsl_base64)` before acting on decisions or artifact digests.
