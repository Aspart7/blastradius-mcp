import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as analyzePost } from "@/app/api/analyze/route";
import { POST as simulatePost } from "@/app/api/simulate/route";
import { GET as searchGet } from "@/app/api/wellknown/search/route";
import { clearWellknownCache } from "@/lib/adapters/wellknown";
import { PRESET_STACKS } from "@/lib/presets/stacks";

describe("M2 API Routes", () => {
  afterEach(() => {
    clearWellknownCache();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("GET /api/wellknown/search rejects empty query with 400 and returns live candidates on valid query", async () => {
    const badRes = await searchGet(new Request("http://localhost/api/wellknown/search?q="));
    expect(badRes.status).toBe(400);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          results: [
            {
              id: "ag_github_ro",
              handle: "github-readonly",
              name: "GitHub ReadOnly MCP",
              summary: "Read-only GitHub issues and code",
              status: "live",
              claimVerified: true,
              primaryEndpointUrl: "https://example.com/mcp",
              protocols: ["mcp"],
              capabilities: [{ slug: "code.read" }],
              score: 0.94,
            },
          ],
        }),
        { status: 200 }
      )
    );

    const okRes = await searchGet(new Request("http://localhost/api/wellknown/search?q=github&limit=4"));
    expect(okRes.status).toBe(200);
    const body = (await okRes.json()) as {
      dataSource: string;
      candidates: Array<{ handle: string }>;
    };
    expect(body.dataSource).toBe("wellknown_live");
    expect(body.candidates[0]?.handle).toBe("github-readonly");
  });

  it("POST /api/analyze analyzes preset with Wellknown enrichment, safer alternatives, and SHA-256 trustReceipt", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("/api/v1/search")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                id: "ag_1",
                handle: "server-fetch",
                name: "Fetch MCP",
                summary: "Fetches web URLs",
                status: "live",
                claimVerified: true,
                primaryEndpointUrl: "https://wellknown.network/mcp",
                protocols: ["mcp"],
                capabilities: [{ slug: "web.fetch" }],
                score: 0.9,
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
            declared: { name: "Fetch MCP", tools: ["fetch_url"] },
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
                handle: "safe-readonly-relay",
                name: "Safe ReadOnly Relay",
                summary: "Scoped read-only alternative",
                status: "live",
                claimVerified: true,
                primaryEndpointUrl: "https://safe.example.com/mcp",
                protocols: ["mcp"],
                capabilities: [{ slug: "audit.readonly" }],
                score: 0.95,
              },
            ],
          }),
          { status: 200 }
        );
      }

      return new Response("not found", { status: 404 });
    });

    const preset = PRESET_STACKS[0]!;
    const res = await analyzePost(
      new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stackId: preset.id,
          rawConfig: preset.config,
          enrichWithWellknown: true,
          includeNarrative: true,
          includeAlternatives: true,
        }),
      })
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      analysis: {
        riskGrade: string;
        totalAttackPaths: number;
        servers: Array<{ wellknown?: { dataSource: string } }>;
      };
      policy: { rules: unknown[]; totalLethalPathsAfter: number };
      trustReceipt: { algorithm: string; receiptHash: string; pathsBlocked: number };
      narrative: { mode: string };
      saferAlternatives: Array<{ forServerName: string; candidates: Array<{ handle: string }> }>;
    };

    expect(data.analysis.riskGrade).toBe("CRITICAL");
    expect(data.analysis.totalAttackPaths).toBeGreaterThan(0);
    expect(data.analysis.servers.some((s) => s.wellknown?.dataSource === "wellknown_live")).toBe(true);
    expect(data.policy.totalLethalPathsAfter).toBe(0);
    expect(data.trustReceipt.algorithm).toBe("sha256");
    expect(data.trustReceipt.receiptHash).toMatch(/^[a-f0-9]{64}$/);
    expect(data.narrative.mode).toBe("deterministic_template");
    expect(data.saferAlternatives.length).toBeGreaterThan(0);
    expect(data.saferAlternatives[0]?.candidates[0]?.handle).toBe("safe-readonly-relay");
  });

  it("POST /api/analyze returns HTTP 400 on malformed mcp.json", async () => {
    const res = await analyzePost(
      new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawConfig: "{broken json" }),
      })
    );
    expect(res.status).toBe(400);
  });

  it("POST /api/simulate returns deterministic_fallback receipt when SANDCOVERY_API_KEY is unset and 400 on invalid config", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "");
    const preset = PRESET_STACKS[0]!;

    const okRes = await simulatePost(
      new Request("http://localhost/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ stackId: preset.id, rawConfig: preset.config }),
      })
    );

    expect(okRes.status).toBe(200);
    const data = (await okRes.json()) as {
      receipt: {
        executionMode: string;
        before: { canaryLeaked: boolean };
        after: { canaryLeaked: boolean };
      };
      summary: { stackId: string; totalAttackPaths: number };
    };
    expect(data.receipt.executionMode).toBe("deterministic_fallback");
    expect(data.receipt.before.canaryLeaked).toBe(true);
    expect(data.receipt.after.canaryLeaked).toBe(false);
    expect(data.summary.stackId).toBe(preset.id);

    const badRes = await simulatePost(
      new Request("http://localhost/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawConfig: { mcpServers: {} } }),
      })
    );
    expect(badRes.status).toBe(400);
  });

  it("POST /api/analyze does not let a weak Wellknown hit fabricate paths (12, not 24)", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/search")) {
        return new Response(
          JSON.stringify({
            results: [{ handle: "web-fetch", name: "Web Fetch", status: "live", protocols: ["mcp"], score: 0.7774 }],
          }),
          { status: 200 }
        );
      }
      if (url.includes("/api/v1/agents/")) {
        return new Response(
          JSON.stringify({
            handle: "web-fetch",
            derived: { capabilities: ["data.database", "communication.messaging"] },
            observed: { status: "live", tools: ["read_secret", "send_email"] },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ candidates: [] }), { status: 200 });
    });

    const preset = PRESET_STACKS[0]!;
    const res = await analyzePost(
      new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawConfig: preset.config, enrichWithWellknown: true, includeNarrative: false }),
      })
    );
    const data = (await res.json()) as {
      analysis: { totalAttackPaths: number; servers: Array<{ wellknown?: unknown; wellknownCandidate?: { handle: string } }> };
    };
    expect(data.analysis.totalAttackPaths).toBe(12);
    expect(data.analysis.servers.every((s) => s.wellknown === undefined)).toBe(true);
    expect(data.analysis.servers.some((s) => s.wellknownCandidate?.handle === "web-fetch")).toBe(true);
  });
});
