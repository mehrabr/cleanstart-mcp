# cleanstart-mcp

> A Model Context Protocol server that executes agent code inside **CleanStart hardened containers** — not public base images.

Built by [Mehrab Rahman](https://mehrabr.com) as a proof-of-concept for the gap between existing MCP sandboxes and proper supply chain security.

---

## The Problem

Every existing MCP code sandbox defaults to public base images:

```
python:3.11    →  169 CVEs
node:20        →  213 CVEs  
golang:1.22    →   88 CVEs
ubuntu:22.04   →  247 CVEs
```

When an AI agent executes code in a sandbox built on these images, the sandbox itself inherits all those vulnerabilities. A compromised dependency or a prompt-injected payload has pre-existing privilege escalation paths to work with.

The LiteLLM supply chain attack (March 2026) showed that **container users were protected; pip users were not**. The container is the safety layer — but only if the container starts clean.

## The Fix

```
cleanstart/python:latest-dev  →  0 CVEs  ✓ signed  ✓ SBOM  ✓ ~65MB
cleanstart/node:latest-dev    →  0 CVEs  ✓ signed  ✓ SBOM  ✓ ~95MB
cleanstart/go:latest-dev      →  0 CVEs  ✓ signed  ✓ SBOM  ✓ ~120MB
```

> The `-dev` variants carry the toolchain needed to *execute* code (interpreter/compiler); the distroless `:latest` images are for shipping the final artifact. This server runs the `-dev` images so agents can actually run code inside them.

**One line change. Same agent workflow. Zero inherited vulnerabilities.**

---

## Installation

**Prerequisites:** Docker Desktop running, Node.js 18+

```bash
git clone https://github.com/mehrabr/cleanstart-mcp
cd cleanstart-mcp
npm install
```

### Configure in Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cleanstart": {
      "command": "node",
      "args": ["/absolute/path/to/cleanstart-mcp/cleanstart-mcp-server.mjs"]
    }
  }
}
```

Restart Claude Desktop. The server will appear in your MCP tools.

### Configure in Claude Code

```bash
claude mcp add cleanstart -- node /path/to/cleanstart-mcp/cleanstart-mcp-server.mjs
```

---

## Tools

### `run_code`
Execute a code snippet in a CleanStart hardened container.

```
runtime: python | node | go | bash
network: false (default — disabled for security)
memory_mb: 256 (default)
timeout_seconds: 30 (default, max 120)
max_output_kb: 256 (default — output truncated past this)
verify: false (default — set true to require a valid signature, fail-closed)
```

Security defaults applied automatically:
- `--cap-drop=ALL` — no Linux capabilities
- `--security-opt=no-new-privileges` — no privilege escalation  
- `--read-only` — immutable container filesystem
- `--network=none` — no network access by default
- `--user=65534` — runs as nobody, not root
- `--memory=256m` — prevents resource exhaustion
- `--pids-limit=50` — prevents fork bombs

### `list_images`
Show all available CleanStart images with CVE counts and size comparisons.

### `compare_images`
Side-by-side security comparison: public image vs CleanStart equivalent.

```
Input:  runtime = "python"
Output: python:3.11 (169 CVEs, 950MB) vs cleanstart/python (0 CVEs, 65MB)
        + one-line Dockerfile migration
```

### `scan_image`
CVE scan any Docker image via trivy (or representative data if trivy not installed).

### `verify_image`
Verify an image's cosign signature against your configured signing policy (see [Signature Verification](#signature-verification)). Reports `verified` / `failed` / `no-policy` / `skipped`.

### `sbom_inspect`
Inspect an image's Software Bill of Materials — package count, format, and a sample of packages. Uses `syft` if installed, otherwise an SBOM attached via `cosign`.

---

## Signature Verification

"Signed images" only means something if the signature is checked. Point the server at a signer identity and it will verify with `cosign` before running:

```bash
# Keyless (Fulcio/Sigstore) identity:
export CLEANSTART_COSIGN_IDENTITY='https://github.com/cleanstart/.*'
export CLEANSTART_COSIGN_ISSUER='https://token.actions.githubusercontent.com'

# …or a public key instead:
export CLEANSTART_COSIGN_KEY='/path/to/cosign.pub'

# Make verification mandatory — refuse to run unverified images:
export CLEANSTART_REQUIRE_SIGNATURE=1
```

With no policy configured, code still runs but the result banner shows `Signature: ⚠ no-policy` — verification is always reported, never silently skipped. Per-call, pass `verify: true` to `run_code` / `run_file` to require it for a single run. Pin images by digest by filling in the `digest` field in the image registry.

See [SECURITY.md](SECURITY.md) for the full threat model.

---

## Example Usage in Claude

Once configured, you can ask Claude:

> "Run this Python script in a secure sandbox and show me the output"

> "Compare the security of the python:3.11 image vs the CleanStart equivalent"

> "How many CVEs does node:20 have? Show me what CleanStart's version looks like"

---

## Why This Matters

Chainguard (March 2026) launched **Agent Skills** — hardening the *instruction files* that tell agents what to do. That's the skills layer.

This tool hardens the *execution layer* — the container the agent's code runs inside. Different attack surface, same supply chain security principle.

```
┌─────────────────────────────────────────┐
│  AI Agent                               │
│  ├── Skills (Chainguard Agent Skills)   │  ← instruction layer
│  └── Code Execution Sandbox            │
│       └── Base Image (this tool)       │  ← runtime layer ← CleanStart
└─────────────────────────────────────────┘
```

---

## Demo Script (for PoC/Interview)

```bash
# 1. Start the server (in one terminal)
node cleanstart-mcp-server.mjs

# 2. In Claude Desktop, ask:
#    "Use the cleanstart tool to compare python images"
#    → Shows 169 CVEs vs 0 CVEs, 950MB vs 65MB

# 3. Ask Claude to run code:
#    "Run this Python script in the CleanStart sandbox:
#     import sys; print(f'Python {sys.version}'); print('No CVEs here.')"
#    → Executes inside cleanstart/python with full security profile shown

# 4. Show the gap:
#    "Try to find curl inside the CleanStart python container"
#    → Claude tries: docker run cleanstart/python which curl
#    → Not found — hardening visible in practice
```

---

## Roadmap

- [x] Add `verify_image` tool — cosign signature verification
- [x] Add `sbom_inspect` tool — parse and display SBOM from CleanStart image  
- [ ] Support CleanStart enterprise registry (authenticated pulls)
- [ ] Add waddler integration — run DuckDB ETL pipelines in CleanStart containers
- [ ] Kubernetes admission webhook example

---

*Built on [Model Context Protocol](https://modelcontextprotocol.io) · Images from [CleanStart](https://cleanstart.com) · Scanning by [Trivy](https://trivy.dev)*
