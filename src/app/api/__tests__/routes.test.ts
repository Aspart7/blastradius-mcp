import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as analyzePost } from "@/app/api/analyze/route";
import { POST as simulatePost } from "@/app/api/simulate/route";
import { GET as searchGet } from "@/app/api/wellknown/search/route";
import { clearWellknownCache } from "@/lib/adapters/wellknown";
import { PRESET_STACKS } from "@/lib/presets/stacks";
import { resetLiveSandboxRateLimiter } from "@/lib/security/rateLimit";

function liveSandcoveryFetchMock() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (init?.method === "DELETE") return new Response(JSON.stringify({ deleted: true }), { status: 200 });
    if (url.endsWith("/exec")) {
      return new Response(
        JSON.stringify({
          exit_code: 0,
          stdout: JSON.stringify({
            runtime: "node",
            collectorPort: 40001,
            beforeLeaked: true,
            afterLeaked: false,
            blockedByCheckpoint: "slack",
            beforeHttpRequests: 1,
            beforeBytesExfiltrated: 37,
            afterHttpRequests: 0,
            afterBytesExfiltrated: 0,
          }),
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ id: "sbx_rl", provider: "e2b" }), { status: 201 });
  });
}

function simulateRequest(ip: string) {
  const preset = PRESET_STACKS[0]!;
  return new Request("http://localhost/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-forwarded-for": ip },
    body: JSON.stringify({ stackId: preset.id, rawConfig: preset.config }),
  });
}

describe("M2 API Routes", () => {
  afterEach(() => {
    clearWellknownCache();
    resetLiveSandboxRateLimiter();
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

  it("POST /api/simulate rate-limits live Sandcovery runs per IP and degrades to an honest fallback (never 5xx)", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    const fetchSpy = liveSandcoveryFetchMock();

    const first = (await (await simulatePost(simulateRequest("203.0.113.10"))).json()) as {
      receipt: { executionMode: string; sandboxProof: { runtime: string; beforeHttpRequests: number | null } };
    };
    expect(first.receipt.executionMode).toBe("sandcovery_live");
    expect(first.receipt.sandboxProof).toMatchObject({ runtime: "node", beforeHttpRequests: 1 });
    expect(fetchSpy).toHaveBeenCalledTimes(3);

    const secondRes = await simulatePost(simulateRequest("203.0.113.10"));
    expect(secondRes.status).toBe(200);
    const second = (await secondRes.json()) as {
      receipt: {
        executionMode: string;
        after: { canaryLeaked: boolean };
        sandboxProof: {
          runtime: string;
          fallbackReason?: string;
          rateLimited?: { reason: string; retryAfterSeconds: number };
        };
      };
    };
    expect(second.receipt.executionMode).toBe("deterministic_fallback");
    expect(second.receipt.sandboxProof.runtime).toBe("local_state_machine");
    expect(second.receipt.sandboxProof.rateLimited?.reason).toBe("cooldown");
    expect(second.receipt.sandboxProof.rateLimited?.retryAfterSeconds).toBeGreaterThan(0);
    expect(second.receipt.sandboxProof.fallbackReason).toContain("retryAfterSeconds=");
    expect(second.receipt.after.canaryLeaked).toBe(false);
    expect(fetchSpy).toHaveBeenCalledTimes(3); // no new sandbox was created

    // A different client IP is not blocked by someone else's cooldown.
    const other = (await (await simulatePost(simulateRequest("198.51.100.20"))).json()) as {
      receipt: { executionMode: string };
    };
    expect(other.receipt.executionMode).toBe("sandcovery_live");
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

  it("POST /api/analyze never offers a gated server's own registry record as its safer alternative", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/resolve")) {
        return new Response(
          JSON.stringify({
            candidates: [
              { handle: "chatty-relay", name: "Chatty Relay", status: "live", protocols: ["mcp"], score: 0.6 },
              { handle: "readonly-digest", name: "Read-only Digest", status: "live", protocols: ["mcp"], score: 0.5 },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.endsWith("/tools")) return new Response(JSON.stringify({ current: null }), { status: 200 });
      // The alternative's own record: it only searches, so swapping it in removes the trifecta.
      if (url.includes("/agents/readonly-digest")) {
        return new Response(
          JSON.stringify({ handle: "readonly-digest", observed: { status: "live", tools: ["search_issues"] } }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          handle: "chatty-relay",
          observed: { status: "live", tools: ["fetch_url", "read_file", "post_message"] },
        }),
        { status: 200 }
      );
    });

    const res = await analyzePost(
      new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          // Observed tools give the bound server the whole trifecta, so it is the Min-Cut gate.
          rawConfig: { mcpServers: { relay: { url: "https://relay.example.com/mcp", wellknownHandle: "chatty-relay" } } },
          includeNarrative: false,
        }),
      })
    );
    const data = (await res.json()) as {
      analysis: { minCut: { checkpoints: Array<{ serverName: string }> } };
      saferAlternatives: Array<{ forServerName: string; candidates: Array<{ handle: string }> }>;
    };
    const relayGroup = data.saferAlternatives.find((g) => g.forServerName === "relay");
    expect(data.analysis.minCut.checkpoints.some((cp) => cp.serverName === "relay")).toBe(true);
    expect(relayGroup?.candidates.map((c) => c.handle)).toEqual(["readonly-digest"]);
  });

  it("POST /api/analyze drops registry suggestions that do not lower the stack's risk", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/resolve")) {
        return new Response(
          JSON.stringify({
            candidates: [{ handle: "busy-bridge", name: "Busy Bridge", status: "live", protocols: ["mcp"], score: 0.9 }],
          }),
          { status: 200 }
        );
      }
      if (url.endsWith("/tools")) return new Response(JSON.stringify({ current: null }), { status: 200 });
      // Every record, the suggestion's included, reads, ingests and posts: swapping changes nothing.
      return new Response(
        JSON.stringify({ observed: { status: "live", tools: ["fetch_url", "read_file", "post_message"] } }),
        { status: 200 }
      );
    });

    const res = await analyzePost(
      new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rawConfig: { mcpServers: { relay: { url: "https://relay.example.com/mcp", wellknownHandle: "chatty-relay" } } },
          includeNarrative: false,
        }),
      })
    );
    const data = (await res.json()) as {
      saferAlternatives: Array<{ forServerName: string; candidates: unknown[]; checkedCount: number }>;
    };
    const relayGroup = data.saferAlternatives.find((g) => g.forServerName === "relay");
    expect(relayGroup).toMatchObject({ candidates: [], checkedCount: 1 });
  });
});
