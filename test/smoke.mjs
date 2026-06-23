#!/usr/bin/env node
/**
 * Smoke test — boots the MCP server over stdio and exercises the parts that
 * don't need Docker (tool listing + the two tools that fall back to static /
 * representative data). Proves the server starts, registers every tool, and
 * answers calls. Runs in CI with no Docker, no trivy, no cosign.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import assert from "node:assert/strict";

const EXPECTED_TOOLS = [
  "compare_images",
  "list_images",
  "run_code",
  "run_file",
  "scan_image",
  "sbom_inspect",
  "verify_image",
];

const transport = new StdioClientTransport({
  command: "node",
  args: ["cleanstart-mcp-server.mjs"],
});
const client = new Client({ name: "cleanstart-mcp-smoke", version: "0.0.0" }, { capabilities: {} });

try {
  await client.connect(transport);

  // 1) Every tool is registered.
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  console.log("tools:", names.join(", "));
  for (const expected of EXPECTED_TOOLS) {
    assert.ok(names.includes(expected), `missing tool: ${expected}`);
  }

  // 2) list_images is static — works without Docker.
  const listed = await client.callTool({ name: "list_images", arguments: {} });
  assert.match(listed.content[0].text, /CleanStart/, "list_images output looks wrong");

  // 3) compare_images falls back to representative data when trivy is absent.
  const compared = await client.callTool({ name: "compare_images", arguments: { runtime: "python" } });
  assert.match(compared.content[0].text, /python/i, "compare_images output looks wrong");

  console.log("✓ smoke test passed");
  await client.close();
  process.exit(0);
} catch (err) {
  console.error("✗ smoke test failed:", err);
  try { await client.close(); } catch {}
  process.exit(1);
}
