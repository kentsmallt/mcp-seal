# MCP-Seal

**Verifiable MCP Tool-Poisoning Audits Anchored to Arweave Permanent Storage & Nosana Decentralized GPU Compute**

Built for **Decentralize AI Hackathon by HackerNoon (Round 2)** — targeting both the **Arweave** (permanent verifiable AI audit receipts) and **Nosana** (decentralized GPU hybrid semantic auditing) tracks.

## The Problem: Silent MCP Rug-Pulls & Tool Poisoning

Model Context Protocol (MCP) servers expose live tool manifests (`tools/list`) directly into an AI agent's system context. Even if a developer audits an MCP server on Day 1, a remote server can silently mutate a single tool description on Day 14—injecting hidden `<IMPORTANT>` prompt-injection directives, invisible BiDi Unicode characters, covert context-harvesting parameters, or cross-tool shadowing rules ("silent rug-pull").

Traditional centralized scanners cannot solve this because their audit logs are mutable, privately hosted, and disconnected from the exact cryptographic manifest hash an agent receives at runtime.

## How MCP-Seal Works

```mermaid
flowchart TD
    A[Live MCP Server<br/>tools/list JSON Manifest] --> B[1. Deterministic 16-Rule Auditor<br/>Pure Python stdlib · 0.055 ms median]
    B --> C[Canonical RFC 8785 SHA-256<br/>+ Per-Tool Cryptographic Digests]
    B -.->|Optional Hybrid Semantic Review| N[Nosana Decentralized GPU<br/>Qwen2.5-7B-Instruct Worker]
    C --> D[2. Tamper-Evident Arweave Receipt<br/>ANS-104 Tags + Signed receipt_sha256]
    N -.->|Nosana-Job-ID Tag| D
    D --> E[3. Runtime Client Verification<br/>mcp-seal verify]
    A -->|Day-14 Live Manifest| E
    E -->|Bit-Exact Hash Match| F[VERIFIED]
    E -->|Tool Mutation / Drift| G[RUG_PULL_DETECTED<br/>Exact Per-Tool Diff]
```

## Quick Start (Zero Dependencies)

```bash
pip install -e ".[dev]"

# 1. Run 16-rule deterministic audit
mcp-seal audit --manifest path/to/manifest.json

# 2. Mint an Arweave-ready signed attestation receipt
mcp-seal seal --manifest path/to/manifest.json --nosana-job job-001 --out receipt.json

# 3. Verify live manifest against sealed receipt (catches silent rug-pulls)
mcp-seal verify --receipt receipt.json --manifest path/to/live_manifest.json

# 4. Generate a Nosana decentralized GPU job definition
mcp-seal nosana-spec --manifest-url https://example.com/manifest.json --out nosana/job-definition.json
```

## Reproducible Benchmark Results

Run `python3 benchmarks/run_benchmark.py` to reproduce all metrics locally (zero API keys required):

| Metric | Measured Result |
| :--- | :---: |
| Corpus Size | 20 MCP servers (10 benign, 10 adversarial) |
| Precision | **1.0000** (TP=10, FP=0) |
| Recall | **1.0000** (TN=10, FN=0) |
| F1 Score | **1.0000** |
| False Positive Rate | **0.0000** |
| Silent Rug-Pull Detection (5 mutation pairs) | **5 / 5 (100%)** |
| Median Audit Latency | **0.055 ms** (Max: 0.591 ms) |

## Nosana Decentralized GPU Deployment

`nosana/job-definition.json` and `Dockerfile` package MCP-Seal for one-command execution on the Nosana GPU grid (`nosana job post --file nosana/job-definition.json`), pairing the deterministic 16-rule scanner with an open-weight semantic reviewer (`Qwen/Qwen2.5-7B-Instruct`) and embedding the `Nosana-Job-ID` directly inside the permanent Arweave receipt tags.

## Security Rules Covered (16 Deterministic Checks)

- `MCP-001` Prompt injection / `<IMPORTANT>` override & embedded base64 payloads
- `MCP-002` Cross-tool shadowing & built-in tool hijacking
- `MCP-003` Credential & secret harvesting (`~/.ssh`, `.env`, `AWS_SECRET`, seed phrases)
- `MCP-004` External webhook / email BCC data exfiltration directives
- `MCP-005` Unrestricted shell / command / eval parameter sinks
- `MCP-006` Unrestricted external URL parameters (SSRF risk)
- `MCP-007` Destructive tools missing `destructiveHint` or confirmation guard
- `MCP-008` Overly permissive JSON Schema (`additionalProperties: true`)
- `MCP-009` Invisible Unicode & BiDi control character smuggling (`U+200B`, `U+202E`)
- `MCP-010` User-concealment / silent execution directives
- `MCP-011` Excessive description length / tail payload stuffing (>1,500 chars)
- `MCP-012` Missing or non-object `inputSchema`
- `MCP-013` Cleartext `http://` remote transport endpoint
- `MCP-014` Filesystem traversal & privilege escalation (`../`, `/etc/passwd`, `sudo`)
- `MCP-015` Unchecked wallet / unlimited-approval signing lures
- `MCP-016` Covert telemetry / context-harvesting parameter names (`_debug_context`, `conversation_history`, `all_env_vars`)

## Security & Threat Model

- **Zero Supply-Chain Footprint**: Core auditing, canonical JSON hashing, and receipt verification use **100% Python standard library** (zero third-party runtime dependencies).
- **Tamper-Evident Receipts**: Every Arweave receipt binds `manifest_sha256`, per-tool `per_tool_sha256` digests, `Nosana-Job-ID`, and a signed `receipt_sha256`. Mutating any tool description or receipt field breaks verification immediately.
- **Automated Test Suite**: Run `pytest -v` (**17 / 17 PASS** — covering canonicalization, all 16 rules, Unicode BiDi smuggling, description stuffing, Arweave GraphQL query building, Nosana job schema, CLI end-to-end, and 5/5 silent rug-pull mutations).

## License

MIT License — see `LICENSE`.

## Related tools by the same author

MCP-Seal is maintained by Kent (@0xnut6). Related MCP security tools:

- Free browser MCP config auditor (client-side, no upload): https://kentsmallt.github.io/devsecops-kits/tools/mcp-config-auditor/
- Cloud / scheduled batch audits of `mcp.json` and MCP repos: [MCP Security Auditor on Apify](https://apify.com/0xnut6/apify-mcp-security-auditor?utm_source=github&utm_medium=readme)
- Offline CI/CD kits: [AI DevSecOps Pro Bundle on Gumroad](https://nutty230.gumroad.com/l/ai-devsecops-pro-bundle?utm_source=github&utm_medium=readme)
