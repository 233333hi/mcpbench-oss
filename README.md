# MCPBench OSS v1.0.0: Offline Stdio MCP Server Compliance, Fuzz & Latency CLI

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-233333hi-mcpbench-oss-03000491/badge.svg)](https://www.tensorblock.co/mcp/servers/github-233333hi-mcpbench-oss-03000491)

![MCPBench Banner](docs/assets/mcpbench-github-og-1280x640.png)

**Validate any stdio JSON-RPC 2.0 MCP server in CI before shipping — zero external packages, zero API calls, and zero orphan child processes.**

Stdio MCP servers often pass happy-path unit checks while shipping broken JSON Schemas (missing `type`, undeclared `required` keys, empty `enum` arrays) or crashing when an AI client sends a wrong JSON type, oversized payload, relative path, or null byte. MCPBench OSS spawns your server over stdio, audits every schema, runs 5 deterministic fuzz categories, records cold and warm `p50/p95/p99` round-trip latency, and returns a `0–100` (`A+` to `F`) score with CI exit codes (`0` / `1`).

- **Try Live in Browser (Zero Install):** [MCPBench Live Sandbox](https://caliperdev.site/playgrounds/mcpbench_live_sandbox.html)
- **AI Developer Tools Portal:** [CaliperDev DevTools (`caliperdev.site/devtools.html`)](https://caliperdev.site/devtools.html)
- **Pro Edition Checkout (itch.io):** [https://lllooo165.itch.io/mcpbench-pro](https://lllooo165.itch.io/mcpbench-pro)

## Core Capabilities (Pure Python Stdlib, 0 External Deps)

1. **Protocol Handshake Audit (`20 pts`)**: Validates JSON-RPC 2.0 `initialize`, `protocolVersion`, `serverInfo`, `capabilities`, and `tools/list`.
2. **Strict JSON-Schema Hygiene (`30 pts`)**: Flags missing `type: "object"`, missing descriptions, undeclared `required` fields, duplicate names, invalid property types, and empty or type-mismatched `enum` values.
3. **Deterministic Boundary & Fuzz Suite (`35 pts`)**: Runs `missing_required`, `wrong_json_type`, `oversized_string` (16 KB), `path_traversal` (`../../etc/passwd`), and `null_control_chars` probes, catching unhandled acceptance, `stderr` leaks, timeouts, and worker crashes.
4. **Cold + Warm Latency & Zero-Orphan Cleanup (`15 pts`)**: Measures cold init + warm `p50/p95/p99` latency and strictly reaps child processes after EOF shutdown on Windows, macOS, and Linux.

## 30-Second Quickstart

```bash
pip install -e .

# 1. Run built-in healthy A+ vs buggy crash F fixture self-test (< 1s)
python -m mcpbench_oss.cli self-test

# 2. Gate your stdio MCP server in CI (exit 1 if score < 80 or crash occurs)
python -m mcpbench_oss.cli bench --cmd "python -m my_mcp_server" --min-score 80 --format markdown

# 3. Inspect the intentionally flawed fixture server
python -m mcpbench_oss.cli bench --fixture buggy --min-score 80
```

## MIT Core vs MCPBench Pro v1.0.0

![MCPBench Pro Feature Card](docs/assets/mcpbench-feature-1200x675.png)

| Capability | MCPBench OSS v1.0.0 (MIT, Free) | MCPBench Pro v1.0.0 (`$29` Indie / `$79` Team / `$199` Org) |
|---|:---:|:---:|
| Pure-Stdlib Handshake & JSON-Schema Hygiene Auditor | Included | Included |
| 5-Category Boundary/Fuzz Harness & Cold/Warm Latency Stats | Included | Included |
| Built-In Healthy `A+` & Crash-on-Fuzz `F` Fixtures + PR Markdown | Included | Included |
| Printable Light/Dark HTML Compliance Scorecard (`--html-out`, 0 CDNs) | No | **Included (`mcpbench.report`)** |
| Direct `--json-out` / `--markdown-out` CI Artifact Writers & `benchmark` CLI | No | **Included** |
| Offline `MCPB` Ed25519 Commercial License (`1 / 5 / Unlimited` seats, 14-day refund) | MIT | **Included** |

- **Direct Checkout (itch.io, $29 Indie / $79 Team / $199 Org):** [https://lllooo165.itch.io/mcpbench-pro](https://lllooo165.itch.io/mcpbench-pro)
- **AI DevTools Hub:** [https://caliperdev.site/devtools.html](https://caliperdev.site/devtools.html)

## License

MIT License (see [LICENSE](LICENSE)).
