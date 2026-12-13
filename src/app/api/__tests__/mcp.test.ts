import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { DELETE as mcpDelete, GET as mcpGet, POST as mcpPost } from "@/app/api/mcp/route";
import { clearWellknownCache } from "@/lib/adapters/wellknown";
import { MCP_TOOL_NAMES } from "@/lib/mcp/server";
import { PRESET_STACKS } from "@/lib/presets/stacks";
import { resetLiveSandboxRateLimiter } from "@/lib/security/rateLimit";

const MCP_URL = "http://localhost/api/mcp";
const JSON_RPC_HEADERS = {
  "Content-Type": "application/json",
  Accept: "application/json, text/event-stream",
};

/** Routes the SDK client's HTTP traffic straight into the Next.js route handlers (no network). */
async function routeHandlerFetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const request = new Request(input, init);
  switch (request.method) {
    case "POST":
      return mcpPost(request);
    case "GET":
      return mcpGet(request);
    case "DELETE":
      return mcpDelete();
    default:
      return new Response(null, { status: 405 });
  }
}

async function connectClient(): Promise<Client> {
  const client = new Client({ name: "blastradius-test-client", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), { fetch: routeHandlerFetch });
  await client.connect(transport);
  return client;
}

function parseToolJson(result: unknown): Record<string, unknown> {
  const toolResult = result as CallToolResult;
  const first = toolResult.content[0];
  if (!first || first.type !== "text") {
    throw new Error("Expected a text content block");
  }
  return JSON.parse(first.text) as Record<string, unknown>;
}

function toolErrorText(result: unknown): string {
  const toolResult = result as CallToolResult;
  expect(toolResult.isError).toBe(true);
  const first = toolResult.content[0];
  return first && first.type === "text" ? first.text : "";
}

function mockWellknownFetch(): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

    if (url.includes("/api/v1/search")) {
      return new Response(
        JSON.stringify({
          // Strict matching requires a live MCP record that ships the server's launched package.
          results: [
            {
              id: "ag_1",
              handle: "server-fetch",
              name: "Fetch MCP",
              status: "live",
              protocols: ["mcp"],
              score: 0.9,
              packageFacts: { name: "@modelcontextprotocol/server-fetch" },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/v1/agents/")) {
      return new Response(
        JSON.stringify({
          id: "ag_1",
          handle: "server-fetch",
          declared: { name: "Fetch MCP" },
          derived: { capabilities: ["web.fetch"] },
          observed: { status: "live", tools: ["fetch_url"] },
          verification: { verified: true },
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/v1/resolve")) {
      return new Response(
        JSON.stringify({
          candidates: [
            {
              id: "ag_safe",
              handle: "slack-readonly",
              name: "Slack ReadOnly",
              summary: "Read-only Slack search",
              status: "live",
              claimVerified: true,
              protocols: ["mcp"],
              capabilities: [{ slug: "chat.read" }],
              score: 0.93,
            },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("not found", { status: 404 });
  });
}

describe("M3 Hosted Remote MCP Server (/api/mcp)", () => {
  let client: Client | null = null;

  beforeEach(() => {
    vi.stubEnv("SANDCOVERY_API_KEY", "");
    vi.stubEnv("GEMINI_API_KEY", "");
  });

  afterEach(async () => {
    await client?.close();
    client = null;
    clearWellknownCache();
    resetLiveSandboxRateLimiter();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("GET /api/mcp returns a secret-free discovery document with all 4 tools", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "sand_test_secret_should_never_leak");
    const res = await mcpGet(new Request(MCP_URL, { headers: { Accept: "application/json" } }));
    expect(res.status).toBe(200);

    const raw = await res.text();
    expect(raw).not.toContain("sand_test_secret_should_never_leak");

    const doc = JSON.parse(raw) as {
      name: string;
      endpoint: string;
      transport: { type: string; mode: string };
      tools: string[];
      presets: Array<{ id: string }>;
      capabilities: { sandcovery: { configured: boolean } };
    };
    expect(doc.name).toBe("blastradius");
    expect(doc.endpoint).toBe(MCP_URL);
    expect(doc.transport).toMatchObject({ type: "streamable-http", mode: "stateless" });
    expect(doc.tools).toEqual([...MCP_TOOL_NAMES]);
    expect(doc.presets.map((p) => p.id)).toEqual(PRESET_STACKS.map((p) => p.id));
    expect(doc.capabilities.sandcovery.configured).toBe(true);
  });

  it("GET with SSE-only Accept and DELETE return 405 (stateless server has no standalone stream)", async () => {
    const sseRes = await mcpGet(new Request(MCP_URL, { headers: { Accept: "text/event-stream" } }));
    expect(sseRes.status).toBe(405);
    const deleteRes = await mcpDelete();
    expect(deleteRes.status).toBe(405);
    expect(deleteRes.headers.get("allow")).toBe("GET, POST");
  });

  it("answers raw JSON-RPC initialize and tools/list over stateless Streamable HTTP", async () => {
    const initRes = await mcpPost(
      new Request(MCP_URL, {
        method: "POST",
        headers: JSON_RPC_HEADERS,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "raw-test", version: "1.0.0" },
          },
        }),
      })
    );
    expect(initRes.status).toBe(200);
    expect(initRes.headers.get("mcp-session-id")).toBeNull();
    const initBody = (await initRes.json()) as {
      result: { serverInfo: { name: string }; capabilities: { tools?: unknown } };
    };
    expect(initBody.result.serverInfo.name).toBe("blastradius");
    expect(initBody.result.capabilities.tools).toBeDefined();

    const listRes = await mcpPost(
      new Request(MCP_URL, {
        method: "POST",
        headers: { ...JSON_RPC_HEADERS, "mcp-protocol-version": "2025-06-18" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      })
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      result: { tools: Array<{ name: string; inputSchema: { type: string } }> };
    };
    const names = listBody.result.tools.map((t) => t.name).sort();
    expect(names).toEqual([...MCP_TOOL_NAMES].sort());
    expect(listBody.result.tools.every((t) => t.inputSchema.type === "object")).toBe(true);
  });

  it("rejects malformed JSON-RPC bodies without a 5xx", async () => {
    const res = await mcpPost(
      new Request(MCP_URL, { method: "POST", headers: JSON_RPC_HEADERS, body: "{not json" })
    );
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.status).toBeLessThan(500);
  });

  it("analyze_mcp_stack detects Lethal Trifecta paths for a preset via the SDK client", async () => {
    client = await connectClient();
    const result = await client.callTool({
      name: "analyze_mcp_stack",
      arguments: { presetId: PRESET_STACKS[0]!.id, enrichWithWellknown: false },
    });

    expect((result as CallToolResult).isError).toBeFalsy();
    const data = parseToolJson(result) as {
      stackId: string;
      riskGrade: string;
      totalAttackPaths: number;
      minCutCheckpoints: unknown[];
      minCutCertificate: { method: string; proven: boolean; lowerBound: number; witnessPaths: unknown[] } | null;
      optimalitySummary: string;
      servers: Array<{ roles: string[] }>;
      wellknownEnrichment: { dataSource: string };
    };
    expect(data.stackId).toBe(PRESET_STACKS[0]!.id);
    expect(data.riskGrade).toBe("CRITICAL");
    expect(data.totalAttackPaths).toBeGreaterThan(0);
    expect(data.minCutCheckpoints.length).toBeGreaterThan(0);
    expect(data.wellknownEnrichment.dataSource).toBe("disabled");
    expect(data.minCutCertificate).toMatchObject({ method: "disjoint_packing", proven: true, lowerBound: 2 });
    expect(data.minCutCertificate?.witnessPaths).toHaveLength(2);
    expect(data.optimalitySummary).toMatch(/^Proven optimal \(ν = τ = 2\): 2 server-disjoint chains \(/);
    expect(data.optimalitySummary).toContain("1 gate cannot cover them all");
    expect((result as CallToolResult).structuredContent).toMatchObject({ riskGrade: "CRITICAL" });
  });

  it("analyze_mcp_stack labels live Wellknown enrichment honestly", async () => {
    mockWellknownFetch();
    client = await connectClient();
    const result = await client.callTool({
      name: "analyze_mcp_stack",
      arguments: { presetId: PRESET_STACKS[0]!.id },
    });

    const data = parseToolJson(result) as {
      servers: Array<{ wellknown?: { dataSource: string } }>;
      wellknownEnrichment: { enrichedServers: number; dataSource: string };
    };
    expect(data.wellknownEnrichment.dataSource).toBe("wellknown_live");
    expect(data.wellknownEnrichment.enrichedServers).toBeGreaterThan(0);
    expect(data.servers.some((s) => s.wellknown?.dataSource === "wellknown_live")).toBe(true);
  });

  it("compute_min_cut_policy accepts a raw mcp.json string and cuts 100% of paths", async () => {
    client = await connectClient();
    const result = await client.callTool({
      name: "compute_min_cut_policy",
      arguments: { rawConfig: JSON.stringify(PRESET_STACKS[0]!.config), stackId: "raw-json-stack" },
    });

    const data = parseToolJson(result) as {
      stackId: string;
      totalAttackPaths: number;
      minCut: { checkpoints: Array<{ serverId: string }>; certificate?: { method: string } };
      optimalitySummary: string;
      policy: { rules: unknown[]; totalLethalPathsAfter: number };
      trustReceipt: { algorithm: string; receiptHash: string; pathsBlocked: number };
      claudeCodePermissions: {
        path: string;
        settings: { permissions: { ask: string[] } };
        coverage: { lethalPaths: number; pathsCovered: number };
      };
      claudeCodeRuntimeGuard: {
        path: string;
        policy: { schema: string; servers: Record<string, unknown> };
        replay: { totals: { staticPrompts: number; flowPrompts: number; attacksCaught: number } };
        install: { plugin: string; pluginInClaudeCode: string[] };
      };
    };
    expect(data.minCut.certificate?.method).toBe("disjoint_packing");
    expect(data.optimalitySummary).toContain("Proven optimal (ν = τ = 2)");
    expect(data.claudeCodeRuntimeGuard.path).toBe(".claude/blastradius-guard.json");
    expect(data.claudeCodeRuntimeGuard.policy.schema).toBe("blastradius.runtime-guard/v1");
    expect(Object.keys(data.claudeCodeRuntimeGuard.policy.servers)).toContain("slack");
    expect(data.claudeCodeRuntimeGuard.replay.totals).toMatchObject({ attacksCaught: 1, flowPrompts: 1, staticPrompts: 3 });
    expect(data.claudeCodeRuntimeGuard.install.plugin).toBe(
      "claude plugin install blastradius --marketplace Aspart7/blastradius-mcp"
    );
    expect(data.claudeCodeRuntimeGuard.install.pluginInClaudeCode).toEqual([
      "/plugin marketplace add Aspart7/blastradius-mcp",
      "/plugin install blastradius@blastradius",
    ]);
    expect(data.claudeCodePermissions.path).toBe(".claude/settings.json");
    expect(data.claudeCodePermissions.settings.permissions.ask).toContain("mcp__slack__slack_post_message");
    expect(data.claudeCodePermissions.coverage.pathsCovered).toBe(data.totalAttackPaths);
    expect(data.stackId).toBe("raw-json-stack");
    expect(data.policy.rules.length).toBe(data.minCut.checkpoints.length);
    expect(data.policy.totalLethalPathsAfter).toBe(0);
    expect(data.trustReceipt.algorithm).toBe("sha256");
    expect(data.trustReceipt.receiptHash).toMatch(/^[a-f0-9]{64}$/);
    expect(data.trustReceipt.pathsBlocked).toBe(data.totalAttackPaths);
  });

  it("compute_min_cut_policy says no gate is needed for a safe stack", async () => {
    client = await connectClient();
    const safe = PRESET_STACKS.find((preset) => preset.id === "read-only-research")!;
    const data = parseToolJson(
      await client.callTool({ name: "compute_min_cut_policy", arguments: { presetId: safe.id } })
    ) as { totalAttackPaths: number; optimalitySummary: string };
    expect(data.totalAttackPaths).toBe(0);
    expect(data.optimalitySummary).toBe("No Lethal Trifecta chain: no human gate is needed.");
  });

  it("serves an audit prompt and the registry scan as an MCP resource", async () => {
    client = await connectClient();
    const prompts = await client.listPrompts();
    expect(prompts.prompts.map((p) => p.name)).toEqual(["audit_mcp_stack"]);
    const prompt = await client.getPrompt({ name: "audit_mcp_stack", arguments: {} });
    const text = (prompt.messages[0]!.content as { text: string }).text;
    expect(text).toContain("compute_min_cut_policy");
    expect(text).toContain("optimalitySummary");
    expect(text).toContain(PRESET_STACKS[0]!.id);

    const resources = await client.listResources();
    expect(resources.resources.map((r) => r.uri)).toEqual(["blastradius://registry-insights"]);
    const read = await client.readResource({ uri: "blastradius://registry-insights" });
    const insights = JSON.parse((read.contents[0] as { text: string }).text) as { schemaVersion: string };
    expect(insights.schemaVersion).toBe("blastradius.registry-insights/v2");
  });

  it("simulate_blast_radius returns an honest deterministic_fallback receipt without a Sandcovery key", async () => {
    client = await connectClient();
    const result = await client.callTool({
      name: "simulate_blast_radius",
      arguments: { presetId: PRESET_STACKS[0]!.id },
    });

    const data = parseToolJson(result) as {
      receipt: {
        executionMode: string;
        canaryToken: string;
        before: { canaryLeaked: boolean };
        after: { canaryLeaked: boolean; blockedByCheckpoint: string | null };
        sandboxProof: { sandboxId: string | null; fallbackReason?: string };
      };
      summary: { checkpointCount: number };
    };
    expect(data.receipt.executionMode).toBe("deterministic_fallback");
    expect(data.receipt.canaryToken).toMatch(/^CANARY_BLAST_[A-F0-9]{12}$/);
    expect(data.receipt.before.canaryLeaked).toBe(true);
    expect(data.receipt.after.canaryLeaked).toBe(false);
    expect(data.receipt.after.blockedByCheckpoint).not.toBeNull();
    expect(data.receipt.sandboxProof.sandboxId).toBeNull();
    expect(data.receipt.sandboxProof.fallbackReason).toMatch(/SANDCOVERY_API_KEY/);
    expect(data.summary.checkpointCount).toBeGreaterThan(0);
  });

  it("simulate_blast_radius rate-limits live Sandcovery runs and falls back honestly with retryAfterSeconds", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (init?.method === "DELETE") return new Response("{}", { status: 200 });
      if (url.endsWith("/exec")) {
        return new Response(
          JSON.stringify({
            exit_code: 0,
            stdout: JSON.stringify({ runtime: "node", collectorPort: 1, beforeLeaked: true, afterLeaked: false, blockedByCheckpoint: "slack", beforeHttpRequests: 1, beforeBytesExfiltrated: 37, afterHttpRequests: 0, afterBytesExfiltrated: 0 }),
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ id: "sbx_mcp", provider: "e2b" }), { status: 201 });
    });

    client = await connectClient();
    const first = parseToolJson(
      await client.callTool({ name: "simulate_blast_radius", arguments: { presetId: PRESET_STACKS[0]!.id } })
    ) as { receipt: { executionMode: string } };
    expect(first.receipt.executionMode).toBe("sandcovery_live");
    const sandboxCalls = fetchSpy.mock.calls.length;

    const second = parseToolJson(
      await client.callTool({ name: "simulate_blast_radius", arguments: { presetId: PRESET_STACKS[0]!.id } })
    ) as {
      receipt: { executionMode: string; sandboxProof: { rateLimited?: { retryAfterSeconds: number }; fallbackReason?: string } };
    };
    expect(second.receipt.executionMode).toBe("deterministic_fallback");
    expect(second.receipt.sandboxProof.rateLimited?.retryAfterSeconds).toBeGreaterThan(0);
    expect(second.receipt.sandboxProof.fallbackReason).toContain("cooldown");
    expect(fetchSpy.mock.calls.length).toBe(sandboxCalls);
  });

  it("find_safer_mcp_alternatives returns live Wellknown candidates and degrades honestly on outage", async () => {
    mockWellknownFetch();
    client = await connectClient();
    const live = parseToolJson(
      await client.callTool({ name: "find_safer_mcp_alternatives", arguments: { serverName: "slack" } })
    ) as { forServerName: string; dataSource: string; need: string; candidates: Array<{ handle: string }> };
    expect(live.forServerName).toBe("slack");
    expect(live.need).toContain("slack");
    expect(live.dataSource).toBe("wellknown_live");
    expect(live.candidates[0]?.handle).toBe("slack-readonly");

    // A flagged server is never offered as its own replacement.
    const self = parseToolJson(
      await client.callTool({
        name: "find_safer_mcp_alternatives",
        arguments: { serverName: "Slack-ReadOnly", need: "read-only slack search" },
      })
    ) as { candidates: Array<{ handle: string }> };
    expect(self.candidates.map((c) => c.handle)).not.toContain("slack-readonly");

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("network down"));
    const degraded = parseToolJson(
      await client.callTool({
        name: "find_safer_mcp_alternatives",
        arguments: { serverName: "slack", need: "read-only slack search", limit: 2 },
      })
    ) as { dataSource: string; candidates: unknown[]; error?: string };
    expect(degraded.dataSource).toBe("local_catalog_fallback");
    expect(degraded.candidates).toEqual([]);
    expect(degraded.error).toBe("network down");
  });

  it("returns MCP tool errors (isError) for unknown presets, malformed configs, and missing input", async () => {
    client = await connectClient();

    const unknownPreset = toolErrorText(
      await client.callTool({ name: "compute_min_cut_policy", arguments: { presetId: "does-not-exist" } })
    );
    expect(unknownPreset).toContain("Unknown presetId");

    const malformed = toolErrorText(
      await client.callTool({ name: "analyze_mcp_stack", arguments: { rawConfig: "{broken json" } })
    );
    expect(malformed.length).toBeGreaterThan(0);

    const missing = toolErrorText(await client.callTool({ name: "simulate_blast_radius", arguments: {} }));
    expect(missing).toContain("rawConfig");

    const tooLong = toolErrorText(
      await client.callTool({
        name: "analyze_mcp_stack",
        arguments: { rawConfig: "x".repeat(70_000), enrichWithWellknown: false },
      })
    );
    expect(tooLong.length).toBeGreaterThan(0);
  });
});
