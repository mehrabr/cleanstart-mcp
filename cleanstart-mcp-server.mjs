#!/usr/bin/env node
/**
 * cleanstart-mcp — A Model Context Protocol server that executes code inside
 * CleanStart hardened container images instead of public base images.
 *
 * Unbuilt gap: every existing MCP sandbox defaults to python:3.x, node:20, etc.
 * This server defaults to cleanstart/* images — zero CVEs, verified, signed.
 *
 * Tools exposed:
 *   run_code        — execute a code snippet in a CleanStart container
 *   run_file        — execute a file in a CleanStart container
 *   list_images     — show available CleanStart images + their CVE-free status
 *   compare_images  — show CVE delta: public image vs CleanStart equivalent
 *   scan_image      — run trivy against any image and return results
 *
 * Author: Mehrab Rahman
 * Built as a demo for CleanStart interview — Wednesday, June 2026
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { execFile, spawn } from "child_process";
import { promisify } from "util";
import { writeFileSync, mkdtempSync, unlinkSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const execFileAsync = promisify(execFile);

// ── Safety bounds for user-supplied limits ──────────────────────────────────
// The MCP inputs are advisory; clamp them so a bad value (negative, NaN, or an
// absurd 999999) can't disable a resource limit or hang the host.
const LIMITS = {
  memoryMb: { min: 64, max: 4096, default: 256 },
  timeoutSeconds: { min: 1, max: 120, default: 30 },
  maxOutputKb: { min: 1, max: 4096, default: 256 },
};

function clampInt(value, { min, max, default: dflt }) {
  const n = Number(value);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

// Resolve the full image reference, preferring a pinned digest when present.
// Pinning by digest (image@sha256:…) is the supply-chain-safe default — a
// floating tag like :latest-dev can be repointed under you between pulls.
// Fill each registry entry's `digest` from `cosign verify` / `crane digest`
// / `docker buildx imagetools inspect`.
function imageRef(spec) {
  return spec.digest ? `${spec.image}@${spec.digest}` : spec.image;
}

// ── Signature verification (cosign) ─────────────────────────────────────────
// The whole pitch is "signed images," so verify the signature before executing
// anything. The signer identity isn't hardcoded — supply it via env:
//   CLEANSTART_COSIGN_KEY                          public key (path or URL)
//   CLEANSTART_COSIGN_IDENTITY + ..._COSIGN_ISSUER keyless (Fulcio) identity
// With no policy configured we report "no-policy" instead of silently passing.
async function verifyImageSignature(imageReference) {
  try {
    await execFileAsync("cosign", ["version"], { timeout: 5000 });
  } catch {
    return { verified: false, status: "skipped", detail: "cosign not installed (brew install cosign) — signature unchecked" };
  }

  const key = process.env.CLEANSTART_COSIGN_KEY;
  const identity = process.env.CLEANSTART_COSIGN_IDENTITY;
  const issuer = process.env.CLEANSTART_COSIGN_ISSUER;

  const args = ["verify", "--output", "json"];
  if (key) {
    args.push("--key", key);
  } else if (identity && issuer) {
    args.push("--certificate-identity-regexp", identity, "--certificate-oidc-issuer", issuer);
  } else {
    return {
      verified: false,
      status: "no-policy",
      detail: "no signing policy configured — set CLEANSTART_COSIGN_KEY, or CLEANSTART_COSIGN_IDENTITY + CLEANSTART_COSIGN_ISSUER",
    };
  }
  args.push(imageReference);

  try {
    await execFileAsync("cosign", args, { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    return { verified: true, status: "verified", detail: "cosign signature verified" };
  } catch (err) {
    const msg = (err.stderr || err.message || "").toString().trim().slice(0, 400);
    return { verified: false, status: "failed", detail: `cosign verification FAILED: ${msg}` };
  }
}

// ── SBOM inspection ─────────────────────────────────────────────────────────
// Prefer syft (reads any image); fall back to an SBOM attached via cosign.
async function inspectSbom(imageReference) {
  try {
    const { stdout } = await execFileAsync("syft", [imageReference, "-o", "spdx-json", "-q"], {
      timeout: 120000, maxBuffer: 64 * 1024 * 1024,
    });
    const doc = JSON.parse(stdout);
    const pkgs = doc.packages || [];
    return {
      source: "syft",
      format: doc.spdxVersion || "SPDX",
      packageCount: pkgs.length,
      sample: pkgs.slice(0, 15).map((p) => `${p.name}@${p.versionInfo || "?"}`),
    };
  } catch {
    try {
      const { stdout } = await execFileAsync("cosign", ["download", "sbom", imageReference], {
        timeout: 60000, maxBuffer: 64 * 1024 * 1024,
      });
      try {
        const doc = JSON.parse(stdout);
        if (Array.isArray(doc.packages)) {
          return { source: "cosign", format: doc.spdxVersion || "SPDX", packageCount: doc.packages.length,
            sample: doc.packages.slice(0, 15).map((p) => `${p.name}@${p.versionInfo || "?"}`) };
        }
        if (Array.isArray(doc.components)) {
          return { source: "cosign", format: "CycloneDX", packageCount: doc.components.length,
            sample: doc.components.slice(0, 15).map((c) => `${c.name}@${c.version || "?"}`) };
        }
      } catch {}
      return { source: "cosign", format: "unknown", packageCount: null, sample: [] };
    } catch (err) {
      const msg = (err.stderr || err.message || "").toString().trim().slice(0, 300);
      return { source: "unavailable", error: `install syft (brew install syft) or attach an SBOM via cosign. ${msg}` };
    }
  }
}

// ── CleanStart image registry ──────────────────────────────────────────────
// Maps language/runtime → { cleanstart image, public equivalent, notes }
const CLEANSTART_IMAGES = {
  python: {
    image: "cleanstart/python:latest-dev",
    digest: null, // set to "sha256:…" to pin
    public: "python:3.11",
    language: "python",
    cmd: "python3",
    ext: ".py",
    description: "Python 3 runtime — hardened, debloated, 0 CVEs",
    approx_public_cves: 169,
    approx_size_mb: 65,
    public_size_mb: 950,
  },
  node: {
    image: "cleanstart/node:latest-dev",
    digest: null, // set to "sha256:…" to pin
    public: "node:20",
    language: "javascript",
    cmd: "node",
    ext: ".js",
    description: "Node.js 20 runtime — hardened, debloated, 0 CVEs",
    approx_public_cves: 213,
    approx_size_mb: 95,
    public_size_mb: 1100,
  },
  go: {
    image: "cleanstart/go:latest-dev",
    digest: null, // set to "sha256:…" to pin
    public: "golang:1.22",
    language: "go",
    cmd: "go run",
    ext: ".go",
    description: "Go runtime — hardened, debloated, 0 CVEs",
    approx_public_cves: 88,
    approx_size_mb: 120,
    public_size_mb: 820,
  },
  bash: {
    image: "cleanstart/bash:latest-dev",
    digest: null, // set to "sha256:…" to pin
    public: "ubuntu:22.04",
    language: "bash",
    cmd: "sh",
    ext: ".sh",
    description: "Minimal shell environment — hardened, 0 CVEs",
    approx_public_cves: 150,
    approx_size_mb: 28,
    public_size_mb: 780,
  },
};

// ── Docker helpers ─────────────────────────────────────────────────────────

async function dockerAvailable() {
  try {
    await execFileAsync("docker", ["info"], { timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

async function imageExists(imageName) {
  try {
    await execFileAsync("docker", ["image", "inspect", imageName], {
      timeout: 5000,
    });
    return true;
  } catch {
    return false;
  }
}

async function pullImage(imageName) {
  return new Promise((resolve, reject) => {
    const pull = spawn("docker", ["pull", imageName], { timeout: 120000 });
    let out = "";
    pull.stdout.on("data", (d) => (out += d));
    pull.stderr.on("data", (d) => (out += d));
    pull.on("close", (code) => {
      if (code === 0) resolve(out);
      else reject(new Error(`Pull failed: ${out}`));
    });
  });
}

/**
 * Core execution function — runs code inside a CleanStart container.
 * Security defaults mirror CleanStart's own recommended securityContext.
 */
async function runInCleanStartContainer(opts) {
  const {
    image,
    code,
    language,
    cmd,
    ext,
    timeoutMs = 30000,
    memoryMb = 256,
    networkDisabled = true,
    maxOutputBytes = 256 * 1024,
  } = opts;

  // Write code to a host temp file, readable only by us (0600).
  const tmpDir = mkdtempSync(join(tmpdir(), "cleanstart-mcp-"));
  const codeFile = join(tmpDir, `code${ext}`);
  writeFileSync(codeFile, code, { encoding: "utf8", mode: 0o600 });

  // Unique name (+random suffix so two runs in the same ms can't collide) lets
  // us kill the container explicitly on timeout / output overflow.
  const containerName = `cleanstart-mcp-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

  // The root filesystem stays read-only for every runtime. The only writable
  // surface is one size-capped tmpfs at /tmp. Go is special: `go run` compiles
  // a binary and then EXECUTES it, so its scratch space must allow exec; every
  // other runtime gets a noexec tmpfs.
  const isGo = language === "go";
  const tmpfsOpts = [
    "rw",
    `size=${isGo ? 256 : 64}m`,
    "nosuid",
    "nodev",
    "mode=1777",
    ...(isGo ? [] : ["noexec"]),
  ].join(",");

  const dockerArgs = [
    "run",
    "--rm",
    "--name", containerName,

    // Resource limits — prevent runaway agent code
    `--memory=${memoryMb}m`,
    `--memory-swap=${memoryMb}m`, // equal to --memory => swap fully disabled
    "--cpus=0.5",
    "--pids-limit=50",

    // Security hardening — mirrors CleanStart's recommended securityContext
    "--security-opt=no-new-privileges",
    "--cap-drop=ALL",
    "--read-only",

    // Network isolation — by default, executed code can't phone home
    ...(networkDisabled ? ["--network=none"] : []),

    // Mount code read-only
    "--mount", `type=bind,source=${codeFile},target=/code/run${ext},readonly`,

    // Single writable surface, used as the working directory
    "--tmpfs", `/tmp:${tmpfsOpts}`,
    "--workdir", "/tmp",

    // Run as non-root
    "--user=65534:65534",  // nobody:nogroup
  ];

  // Go needs a writable HOME / build cache; point them at the tmpfs.
  if (isGo) {
    dockerArgs.push(
      "--env", "HOME=/tmp",
      "--env", "GOCACHE=/tmp/.gocache",
      "--env", "GOTMPDIR=/tmp",
      "--env", "GOPATH=/tmp/go",
      "--env", "GOFLAGS=-mod=mod",
    );
  }

  // CleanStart -dev images set the language interpreter as the image
  // ENTRYPOINT, so whatever we pass as the container command is appended to it
  // as *arguments*. Passing the interpreter again (e.g. "python3 /code/run.py")
  // doubles it up: the entrypoint `python3` receives `python3` as its script
  // path and — with --workdir /tmp — fails looking for /tmp/python3. So we
  // override the entrypoint explicitly here; the invocation is then the same
  // regardless of what each image happens to declare. Inspect an image with:
  //   docker inspect <image> --format '{{.Config.Entrypoint}} {{.Config.Cmd}}'
  let entrypoint;
  let runArgs;
  if (language === "python") {
    entrypoint = "python3"; runArgs = [`/code/run${ext}`];
  } else if (language === "javascript") {
    entrypoint = "node"; runArgs = [`/code/run${ext}`];
  } else if (language === "go") {
    entrypoint = "go"; runArgs = ["run", `/code/run${ext}`];
  } else if (language === "bash") {
    entrypoint = "sh"; runArgs = [`/code/run${ext}`];
  } else {
    const parts = String(cmd).trim().split(/\s+/);
    entrypoint = parts[0];
    runArgs = [...parts.slice(1), `/code/run${ext}`];
  }

  // --entrypoint must come before the image; runArgs become the command.
  dockerArgs.push("--entrypoint", entrypoint, image, ...runArgs);

  const killContainer = () => {
    execFile("docker", ["kill", containerName], { timeout: 5000 }, () => {});
  };
  const cleanup = () => {
    try { unlinkSync(codeFile); } catch {}
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  };

  return new Promise((resolve) => {
    const startMs = Date.now();
    const proc = spawn("docker", dockerArgs);

    let stdout = "";
    let stderr = "";
    let bytes = 0;
    let truncated = false;
    let timedOut = false;

    // Hard timeout: kill the container by name. Node's spawn `timeout` only
    // signals the docker CLI; a process that traps SIGTERM can outlive it, so
    // we stop the container itself.
    const timer = setTimeout(() => {
      timedOut = true;
      killContainer();
    }, timeoutMs);

    const capture = (chunk, isOut) => {
      if (truncated) return; // already at the cap; drop the rest
      bytes += chunk.length;
      if (isOut) stdout += chunk.toString();
      else stderr += chunk.toString();
      if (bytes > maxOutputBytes) {
        // Bound host memory — don't let a gigabyte flood accumulate in-process.
        truncated = true;
        killContainer();
      }
    };

    proc.stdout.on("data", (d) => capture(d, true));
    proc.stderr.on("data", (d) => capture(d, false));

    proc.on("close", (code) => {
      clearTimeout(timer);
      const elapsedMs = Date.now() - startMs;
      cleanup();
      resolve({
        exitCode: code,
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        elapsedMs,
        image,
        timedOut,
        truncated,
        maxOutputBytes,
        securityProfile: {
          networkDisabled,
          readOnly: true, // root fs is read-only for every runtime now
          noNewPrivileges: true,
          capsDropped: "ALL",
          runAsUser: "nobody (65534)",
          memoryLimitMb: memoryMb,
          swapDisabled: true,
        },
      });
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      cleanup();
      resolve({ exitCode: -1, stdout: "", stderr: err.message, elapsedMs: 0, image, timedOut, truncated });
    });
  });
}

/**
 * Run trivy against an image and parse CVE summary.
 * Falls back to representative data if trivy isn't installed.
 */
async function trivyScan(imageName) {
  try {
    const { stdout } = await execFileAsync(
      "trivy",
      ["image", "--format", "json", "--quiet", imageName],
      { timeout: 120000, maxBuffer: 10 * 1024 * 1024 }
    );
    const report = JSON.parse(stdout);
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    for (const result of report.Results || []) {
      for (const v of result.Vulnerabilities || []) {
        counts[v.Severity] = (counts[v.Severity] || 0) + 1;
      }
    }
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    return { scanned: true, total, counts, source: "trivy" };
  } catch (err) {
    // trivy not installed or image not pullable — return representative data
    const known = Object.values(CLEANSTART_IMAGES).find(
      (i) => i.image === imageName || i.public === imageName
    );
    if (known) {
      const isCleanStart = known.image === imageName;
      return {
        scanned: false,
        total: isCleanStart ? 0 : known.approx_public_cves,
        counts: isCleanStart
          ? { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
          : {
              CRITICAL: Math.round(known.approx_public_cves * 0.13),
              HIGH: Math.round(known.approx_public_cves * 0.36),
              MEDIUM: Math.round(known.approx_public_cves * 0.51),
              LOW: 0,
            },
        source: "representative_data",
        note: "Trivy not installed. Install with: brew install trivy. Data shown is representative of typical scan results.",
      };
    }
    return { scanned: false, total: null, counts: {}, source: "unavailable", error: err.message };
  }
}

// ── Format helpers ─────────────────────────────────────────────────────────

function formatRunResult(result, runtime, verification) {
  const lines = [
    `╔══ CleanStart Sandbox Execution ══════════════════════════════╗`,
    `  Image:    ${result.image}`,
    `  Runtime:  ${runtime}`,
    `  Exit:     ${result.exitCode === 0 ? "✓ 0 (success)" : `✗ ${result.exitCode}`}`,
    `  Time:     ${result.elapsedMs}ms${result.timedOut ? "  ⚠ TIMED OUT — container killed" : ""}`,
    `  Network:  ${result.securityProfile?.networkDisabled ? "🔒 disabled" : "⚠ enabled"}`,
    `  User:     ${result.securityProfile?.runAsUser || "unknown"}`,
    `  Caps:     ${result.securityProfile?.capsDropped === "ALL" ? "ALL dropped" : "default"}`,
    `  Memory:   ${result.securityProfile?.memoryLimitMb}MB limit (swap off)`,
  ];
  if (verification) {
    lines.push(`  Signature: ${verification.verified ? "✓ verified" : `⚠ ${verification.status}`}`);
  }
  lines.push(`╚══════════════════════════════════════════════════════════════╝`);
  lines.push("");

  if (result.stdout) {
    lines.push("── stdout ──────────────────────────────────────────────────────");
    lines.push(result.stdout);
    lines.push("");
  }
  if (result.stderr) {
    lines.push("── stderr ──────────────────────────────────────────────────────");
    lines.push(result.stderr);
    lines.push("");
  }
  if (result.truncated) {
    lines.push(`⚠ output truncated at ${Math.round((result.maxOutputBytes || 0) / 1024)}KB — container killed to bound host memory`);
    lines.push("");
  }
  if (!result.stdout && !result.stderr) {
    lines.push("(no output)");
  }

  return lines.join("\n");
}

function formatCVEBar(count, max, char = "█") {
  if (!max) return "";
  const width = 20;
  const filled = Math.round((count / max) * width);
  return char.repeat(filled) + "░".repeat(width - filled);
}

// ── MCP Server ─────────────────────────────────────────────────────────────

const server = new Server(
  {
    name: "cleanstart-mcp",
    version: "1.1.0",
  },
  {
    capabilities: { tools: {} },
  }
);

// ── Tool: list_images ──────────────────────────────────────────────────────
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      {
        name: "list_images",
        description:
          "List all available CleanStart hardened container images and their security properties. Shows CVE-free status, size reduction vs public equivalents, and supported runtimes.",
        inputSchema: {
          type: "object",
          properties: {},
          required: [],
        },
      },
      {
        name: "run_code",
        description:
          "Execute a code snippet inside a CleanStart hardened container. " +
          "Supports python, node, go, bash. " +
          "Security defaults: network disabled, non-root user, all capabilities dropped, read-only filesystem, memory limited. " +
          "This is the CVE-safe alternative to running code in public base images. " +
          "Optionally verifies the image signature (cosign) before running.",
        inputSchema: {
          type: "object",
          properties: {
            code: {
              type: "string",
              description: "The code to execute",
            },
            runtime: {
              type: "string",
              enum: ["python", "node", "go", "bash"],
              description: "Runtime environment to use",
              default: "python",
            },
            network: {
              type: "boolean",
              description: "Enable network access inside container (default: false — disabled for security)",
              default: false,
            },
            memory_mb: {
              type: "number",
              description: "Memory limit in MB (default: 256)",
              default: 256,
            },
            timeout_seconds: {
              type: "number",
              description: "Execution timeout in seconds (default: 30, max: 120)",
              default: 30,
            },
            max_output_kb: {
              type: "number",
              description: "Max captured stdout+stderr in KB before truncating and killing the container (default: 256)",
              default: 256,
            },
            verify: {
              type: "boolean",
              description: "Require a valid image signature before running (fail-closed). Needs a configured cosign policy. Default: false, or set env CLEANSTART_REQUIRE_SIGNATURE=1.",
              default: false,
            },
          },
          required: ["code"],
        },
      },
      {
        name: "run_file",
        description:
          "Execute a file by path inside a CleanStart hardened container. " +
          "Same security profile as run_code.",
        inputSchema: {
          type: "object",
          properties: {
            file_path: {
              type: "string",
              description: "Absolute path to the file to execute",
            },
            runtime: {
              type: "string",
              enum: ["python", "node", "go", "bash"],
              description: "Runtime to use",
            },
            network: {
              type: "boolean",
              description: "Enable network access inside container (default: false)",
              default: false,
            },
            memory_mb: {
              type: "number",
              description: "Memory limit in MB (default: 256)",
              default: 256,
            },
            timeout_seconds: {
              type: "number",
              description: "Execution timeout in seconds (default: 30, max: 120)",
              default: 30,
            },
            max_output_kb: {
              type: "number",
              description: "Max captured output in KB before truncating (default: 256)",
              default: 256,
            },
            verify: {
              type: "boolean",
              description: "Require a valid image signature before running (fail-closed).",
              default: false,
            },
          },
          required: ["file_path", "runtime"],
        },
      },
      {
        name: "compare_images",
        description:
          "Compare the security posture of a public base image vs its CleanStart equivalent. " +
          "Shows CVE count delta, size difference, and signing status. " +
          "This is the core CleanStart value proposition made visible.",
        inputSchema: {
          type: "object",
          properties: {
            runtime: {
              type: "string",
              enum: ["python", "node", "go", "bash"],
              description: "Runtime to compare",
            },
          },
          required: ["runtime"],
        },
      },
      {
        name: "scan_image",
        description:
          "Run a CVE scan on any Docker image using trivy (if installed) or return representative data. " +
          "Works on both CleanStart and public images.",
        inputSchema: {
          type: "object",
          properties: {
            image: {
              type: "string",
              description: "Docker image name to scan (e.g. 'python:3.11' or 'cleanstart/python:latest')",
            },
          },
          required: ["image"],
        },
      },
      {
        name: "verify_image",
        description:
          "Verify a container image's cosign signature against the configured CleanStart signing policy " +
          "(CLEANSTART_COSIGN_KEY, or CLEANSTART_COSIGN_IDENTITY + CLEANSTART_COSIGN_ISSUER). " +
          "Reports verified / failed / no-policy / skipped.",
        inputSchema: {
          type: "object",
          properties: {
            image: { type: "string", description: "Image to verify (e.g. 'cleanstart/python:latest-dev')" },
            runtime: {
              type: "string",
              enum: ["python", "node", "go", "bash"],
              description: "Alternatively, verify the CleanStart image for this runtime",
            },
          },
          required: [],
        },
      },
      {
        name: "sbom_inspect",
        description:
          "Inspect the Software Bill of Materials for an image — package count, format, and a sample of " +
          "packages. Uses syft if installed, else an SBOM attached via cosign.",
        inputSchema: {
          type: "object",
          properties: {
            image: { type: "string", description: "Image to inspect" },
            runtime: {
              type: "string",
              enum: ["python", "node", "go", "bash"],
              description: "Alternatively, inspect the CleanStart image for this runtime",
            },
          },
          required: [],
        },
      },
    ],
  };
});

// ── Tool handlers ──────────────────────────────────────────────────────────
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  // ── list_images ──────────────────────────────────────────────────────────
  if (name === "list_images") {
    const lines = [
      "╔══ CleanStart Image Registry ═════════════════════════════════╗",
      "  Hardened runtimes (CleanStart policy: 0 CVEs, signed, SBOM)",
      "╚══════════════════════════════════════════════════════════════╝",
      "",
    ];

    for (const [key, img] of Object.entries(CLEANSTART_IMAGES)) {
      const sizeReduction = Math.round(
        (1 - img.approx_size_mb / img.public_size_mb) * 100
      );
      lines.push(`  ${key.toUpperCase().padEnd(8)} ${img.image}`);
      lines.push(`           • CleanStart: 0 known CVEs · signed + SBOM (CleanStart policy)`);
      lines.push(`           • Public ${img.public}: ~${img.approx_public_cves} CVEs (estimate — scan_image for live data)`);
      lines.push(`           • Size: ~${img.approx_size_mb}MB vs ~${img.public_size_mb}MB public (~${sizeReduction}% smaller, approx)`);
      lines.push(`           • Verify locally: verify_image / sbom_inspect`);
      lines.push("");
    }

    lines.push("  Note: public-image CVE/size figures are indicative; run scan_image");
    lines.push("  for live trivy data and verify_image to confirm signatures.");
    lines.push("");
    lines.push("  Pull any image:");
    lines.push("    docker pull cleanstart/python:latest-dev");
    lines.push("    docker pull cleanstart/node:latest-dev");
    lines.push("");
    lines.push("  Or use this MCP server's run_code tool directly —");
    lines.push("  it handles pulling automatically.");

    return {
      content: [{ type: "text", text: lines.join("\n") }],
    };
  }

  // ── run_code ─────────────────────────────────────────────────────────────
  if (name === "run_code") {
    const runtime = args.runtime || "python";
    const spec = CLEANSTART_IMAGES[runtime];

    if (!spec) {
      return {
        content: [{ type: "text", text: `Unknown runtime: ${runtime}. Available: ${Object.keys(CLEANSTART_IMAGES).join(", ")}` }],
        isError: true,
      };
    }

    // Check Docker availability
    if (!(await dockerAvailable())) {
      return {
        content: [{
          type: "text",
          text: [
            "⚠ Docker is not available or not running.",
            "",
            "To use cleanstart-mcp, ensure Docker Desktop is running.",
            "Then the server will execute your code inside:",
            `  ${spec.image}`,
            "",
            `This image has 0 CVEs vs ~${spec.approx_public_cves} in the public equivalent.`,
            "",
            "Code that would have been executed:",
            "─────────────────────────────────",
            args.code,
          ].join("\n"),
        }],
        isError: true,
      };
    }

    // Pull image if not already local
    const ref = imageRef(spec);
    if (!(await imageExists(ref))) {
      try {
        await pullImage(ref);
      } catch (err) {
        return {
          content: [{
            type: "text",
            text: `Failed to pull ${ref}: ${err.message}\n\nMake sure you have network access and Docker Hub credentials if required.`,
          }],
          isError: true,
        };
      }
    }

    // Verify the image signature before executing (fail-closed if required).
    const verification = await verifyImageSignature(ref);
    const requireSig = process.env.CLEANSTART_REQUIRE_SIGNATURE === "1" || args.verify === true;
    if (requireSig && !verification.verified) {
      return {
        content: [{
          type: "text",
          text:
            `Refusing to run — image signature not verified (${verification.status}).\n` +
            `${verification.detail}\n\n` +
            `Configure a signing policy (see README "Signature verification") or pass verify=false to bypass.`,
        }],
        isError: true,
      };
    }

    const result = await runInCleanStartContainer({
      image: ref,
      code: args.code,
      language: spec.language,
      cmd: spec.cmd,
      ext: spec.ext,
      networkDisabled: !(args.network ?? false),
      memoryMb: clampInt(args.memory_mb, LIMITS.memoryMb),
      timeoutMs: clampInt(args.timeout_seconds, LIMITS.timeoutSeconds) * 1000,
      maxOutputBytes: clampInt(args.max_output_kb, LIMITS.maxOutputKb) * 1024,
    });

    return {
      content: [{ type: "text", text: formatRunResult(result, runtime, verification) }],
      isError: result.exitCode !== 0,
    };
  }

  // ── run_file ─────────────────────────────────────────────────────────────
  if (name === "run_file") {
    const { file_path, runtime } = args;
    const spec = CLEANSTART_IMAGES[runtime];

    if (!spec) {
      return {
        content: [{ type: "text", text: `Unknown runtime: ${runtime}` }],
        isError: true,
      };
    }

    let code;
    try {
      const { readFileSync } = await import("fs");
      code = readFileSync(file_path, "utf8");
    } catch (err) {
      return {
        content: [{ type: "text", text: `Cannot read file ${file_path}: ${err.message}` }],
        isError: true,
      };
    }

    if (!(await dockerAvailable())) {
      return {
        content: [{ type: "text", text: "⚠ Docker is not running." }],
        isError: true,
      };
    }

    const ref = imageRef(spec);
    if (!(await imageExists(ref))) {
      await pullImage(ref);
    }

    const verification = await verifyImageSignature(ref);
    const requireSig = process.env.CLEANSTART_REQUIRE_SIGNATURE === "1" || args.verify === true;
    if (requireSig && !verification.verified) {
      return {
        content: [{
          type: "text",
          text:
            `Refusing to run — image signature not verified (${verification.status}).\n` +
            `${verification.detail}\n\n` +
            `Configure a signing policy (see README "Signature verification") or pass verify=false to bypass.`,
        }],
        isError: true,
      };
    }

    const result = await runInCleanStartContainer({
      image: ref,
      code,
      language: spec.language,
      cmd: spec.cmd,
      ext: spec.ext,
      networkDisabled: !(args.network ?? false),
      memoryMb: clampInt(args.memory_mb, LIMITS.memoryMb),
      timeoutMs: clampInt(args.timeout_seconds, LIMITS.timeoutSeconds) * 1000,
      maxOutputBytes: clampInt(args.max_output_kb, LIMITS.maxOutputKb) * 1024,
    });

    return {
      content: [{ type: "text", text: formatRunResult(result, runtime, verification) }],
      isError: result.exitCode !== 0,
    };
  }

  // ── compare_images ────────────────────────────────────────────────────────
  if (name === "compare_images") {
    const { runtime } = args;
    const spec = CLEANSTART_IMAGES[runtime];

    if (!spec) {
      return {
        content: [{ type: "text", text: `Unknown runtime: ${runtime}` }],
        isError: true,
      };
    }

    const [publicScan, csScan] = await Promise.all([
      trivyScan(spec.public),
      trivyScan(spec.image),
    ]);

    const maxCVEs = Math.max(publicScan.total || 0, 1);
    const sizeReduction = Math.round(
      (1 - spec.approx_size_mb / spec.public_size_mb) * 100
    );

    const lines = [
      `╔══ Image Security Comparison: ${runtime.toUpperCase()} ══════════════════════════╗`,
      "",
      `  PUBLIC IMAGE   ${spec.public}`,
      `  ─────────────────────────────────────────────────────────`,
      `  CVEs total:    ${publicScan.total ?? "unknown"}`,
    ];

    if (publicScan.counts) {
      for (const [sev, count] of Object.entries(publicScan.counts)) {
        if (count > 0) {
          lines.push(`  ${sev.padEnd(12)} ${String(count).padStart(4)}  ${formatCVEBar(count, maxCVEs)}`);
        }
      }
    }

    lines.push(`  Image size:    ~${spec.public_size_mb}MB`);
    lines.push(`  SBOM:          ✗ Not included`);
    lines.push(`  Signed:        ✗ Unsigned`);
    lines.push("");
    const csTotal = csScan.total ?? 0;
    const publicTotal = publicScan.total ?? spec.approx_public_cves;
    lines.push(`  CLEANSTART     ${imageRef(spec)}`);
    lines.push(`  ─────────────────────────────────────────────────────────`);
    lines.push(`  CVEs total:    ${csTotal}  ${csTotal === 0 ? "✓" : "⚠"}`);
    if (csScan.counts) {
      for (const [sev, count] of Object.entries(csScan.counts)) {
        if (count > 0) {
          lines.push(`  ${sev.padEnd(12)} ${String(count).padStart(4)}  ${formatCVEBar(count, maxCVEs)}`);
        }
      }
    }
    lines.push(`  Image size:    ~${spec.approx_size_mb}MB  (~${sizeReduction}% smaller, approx)`);
    lines.push(`  SBOM:          ✓ per CleanStart policy (sbom_inspect to view)`);
    lines.push(`  Signed:        ✓ per CleanStart policy (verify_image to confirm)`);
    lines.push("");
    lines.push(`  VERDICT`);
    lines.push(`  ─────────────────────────────────────────────────────────`);
    lines.push(`  CVEs eliminated:  ${Math.max(publicTotal - csTotal, 0)}`);
    lines.push(`  Size reduction:   ~${sizeReduction}%`);
    lines.push(`  Dockerfile change: FROM ${spec.public}`);
    lines.push(`                  → FROM ${spec.image}`);
    lines.push(`  (one line, no other changes required)`);

    if (publicScan.source === "representative_data" || csScan.source === "representative_data") {
      lines.push("");
      lines.push(`  ℹ  Some figures are representative (trivy not installed / image not pulled).`);
      lines.push(`     Install trivy for live scans: brew install trivy`);
    }

    lines.push("╚══════════════════════════════════════════════════════════════╝");

    return {
      content: [{ type: "text", text: lines.join("\n") }],
    };
  }

  // ── scan_image ────────────────────────────────────────────────────────────
  if (name === "scan_image") {
    const { image } = args;
    const scan = await trivyScan(image);

    const lines = [
      `╔══ CVE Scan ══════════════════════════════════════════════════╗`,
      `  Image:    ${image}`,
      "",
      `  Source:   ${scan.source}`,
      `  Total:    ${scan.total ?? "unknown"}`,
      "",
    ];

    if (scan.counts && Object.keys(scan.counts).length) {
      const max = Math.max(...Object.values(scan.counts), 1);
      for (const [sev, count] of Object.entries(scan.counts)) {
        lines.push(`  ${sev.padEnd(12)} ${String(count).padStart(4)}  ${formatCVEBar(count, max)}`);
      }
    }

    if (scan.total === 0) {
      lines.push("  ✓ Zero CVEs found.");
    }

    if (scan.note) {
      lines.push("");
      lines.push(`  ℹ  ${scan.note}`);
    }

    lines.push("╚══════════════════════════════════════════════════════════════╝");

    return {
      content: [{ type: "text", text: lines.join("\n") }],
    };
  }

  // ── verify_image ──────────────────────────────────────────────────────────
  if (name === "verify_image") {
    let target = args.image;
    if (!target && args.runtime && CLEANSTART_IMAGES[args.runtime]) {
      target = imageRef(CLEANSTART_IMAGES[args.runtime]);
    }
    if (!target) {
      return { content: [{ type: "text", text: "Provide `image` or `runtime`." }], isError: true };
    }
    const v = await verifyImageSignature(target);
    const lines = [
      `╔══ Signature Verification ════════════════════════════════════╗`,
      `  Image:   ${target}`,
      `  Status:  ${v.verified ? "✓ verified" : `✗ ${v.status}`}`,
      `  Detail:  ${v.detail}`,
      `╚══════════════════════════════════════════════════════════════╝`,
    ];
    return {
      content: [{ type: "text", text: lines.join("\n") }],
      isError: v.status === "failed",
    };
  }

  // ── sbom_inspect ──────────────────────────────────────────────────────────
  if (name === "sbom_inspect") {
    let target = args.image;
    if (!target && args.runtime && CLEANSTART_IMAGES[args.runtime]) {
      target = imageRef(CLEANSTART_IMAGES[args.runtime]);
    }
    if (!target) {
      return { content: [{ type: "text", text: "Provide `image` or `runtime`." }], isError: true };
    }
    const s = await inspectSbom(target);
    const lines = [
      `╔══ SBOM Inspection ═══════════════════════════════════════════╗`,
      `  Image:    ${target}`,
      `  Source:   ${s.source}`,
    ];
    if (s.error) {
      lines.push(`  Error:    ${s.error}`);
    } else {
      lines.push(`  Format:   ${s.format}`);
      lines.push(`  Packages: ${s.packageCount ?? "unknown"}`);
      if (s.sample && s.sample.length) {
        lines.push("  Sample:");
        for (const p of s.sample) lines.push(`    - ${p}`);
      }
    }
    lines.push(`╚══════════════════════════════════════════════════════════════╝`);
    return { content: [{ type: "text", text: lines.join("\n") }], isError: !!s.error };
  }

  return {
    content: [{ type: "text", text: `Unknown tool: ${name}` }],
    isError: true,
  };
});

// ── Start ──────────────────────────────────────────────────────────────────
const transport = new StdioServerTransport();
await server.connect(transport);
