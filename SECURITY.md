# Security

`cleanstart-mcp` runs **untrusted, agent-generated code** on your machine. That
is the whole point — and it means the security model deserves to be stated
plainly rather than implied by a list of flags.

## Assets we're protecting

- The **host machine** running the MCP server (your laptop / CI runner).
- **Other data and processes** on that host outside the sandbox.
- The **integrity of results** the agent acts on (a tampered image or a faked
  "0 CVEs" claim is its own kind of compromise).

## Trust boundaries

```
 Agent (untrusted prompt + code)
   │  MCP stdio
   ▼
 cleanstart-mcp server (trusted — this code)
   │  docker run ...
   ▼
 Container (untrusted code executes here)  ← the boundary that matters
```

The container boundary is enforced by the Docker daemon and the Linux kernel.
Everything below assumes the daemon and kernel are not themselves compromised.

## Threats defended, and how

| Threat | Control in this server |
|---|---|
| Sandbox inherits CVEs from a bloated base image | Runs in `cleanstart/*` hardened images instead of `python:3.x` etc. |
| Executed code phones home / exfiltrates data | `--network=none` by default (opt-in per call) |
| Privilege escalation inside the container | `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=65534` (nobody) |
| Container writes to / persists on the host | `--read-only` root fs for **every** runtime; only writable surface is a size-capped `tmpfs` |
| Resource exhaustion (CPU/RAM) | `--memory` with `--memory-swap` equal to it (swap **off**), `--cpus=0.5` |
| Fork bombs | `--pids-limit=50` |
| Runaway / non-terminating code | Hard timeout that `docker kill`s the container by name (not just the CLI) |
| Unbounded output OOMs the host process | stdout+stderr capped; container killed on overflow |
| Tampered / unexpected image | Optional `cosign` verification, fail-closed via `verify=true` or `CLEANSTART_REQUIRE_SIGNATURE=1`; digest pinning supported in the registry |
| Code file readable by other host users | Temp file written `0600` and removed after the run |

## Threats NOT defended (know these before you rely on it)

- **Kernel exploits / container escape.** A 0-day in the kernel or runc defeats
  the whole model. For hostile, adversarial workloads use a stronger isolation
  boundary (gVisor, Kata, Firecracker, or a throwaway VM).
- **Malicious-but-correctly-signed images.** Signature verification proves
  *provenance*, not *safety*. A signed image can still be hostile.
- **Egress filtering / allowlisting.** Network is all-or-nothing today. There is
  no per-destination allowlist — `network=true` means full egress. A real
  allowlist needs a proxy/bridge with egress rules, not `docker run` flags; it's
  on the roadmap rather than faked here.
- **Side channels.** Timing, cache, and similar cross-container leakage are out
  of scope.
- **A compromised Docker daemon / host.** The server trusts the daemon it talks
  to. Root-equivalent access to the daemon is root on the host.
- **This server's own dependency supply chain.** It depends on
  `@modelcontextprotocol/sdk`; that trust is inherited.

## Configuring signature verification

Verification is keyed to a signer identity you supply, so it isn't pinned to one
registry's policy:

```bash
# Keyless (Fulcio/Sigstore) identity:
export CLEANSTART_COSIGN_IDENTITY='https://github.com/cleanstart/.*'
export CLEANSTART_COSIGN_ISSUER='https://token.actions.githubusercontent.com'

# …or a public key:
export CLEANSTART_COSIGN_KEY='/path/to/cosign.pub'

# Make verification mandatory (refuse to run unverified images):
export CLEANSTART_REQUIRE_SIGNATURE=1
```

With no policy configured, `run_code` still runs but the banner shows
`Signature: ⚠ no-policy` — verification is reported, never silently skipped.

## Reporting an issue

This is a proof-of-concept, not a production service. If you find a security
problem, please open an issue at
<https://github.com/mehrabr/cleanstart-mcp/issues> or email
mehrabmrahman@gmail.com. Please don't include working exploit payloads in a
public issue.
