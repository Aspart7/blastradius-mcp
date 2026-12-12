import { afterEach, describe, expect, it, vi } from "vitest";
import { TtlCache } from "@/lib/cache/ttlCache";
import {
  clearWellknownCache,
  enrichServersWithWellknown,
  evaluateWellknownMatch,
  fetchWellknownAgentEnrichment,
  resolveSaferAlternatives,
  searchWellknownServers,
  type WellknownSearchCandidate,
} from "@/lib/adapters/wellknown";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig } from "@/lib/engine/parser";
import { PRESET_STACKS } from "@/lib/presets/stacks";

function candidate(overrides: Partial<WellknownSearchCandidate>): WellknownSearchCandidate {
  return {
    id: "ag_x",
    handle: "x",
    name: "X",
    summary: "",
    status: "live",
    claimVerified: false,
    primaryEndpointUrl: null,
    protocols: ["mcp"],
    capabilities: [],
    score: 0.5,
    packageName: null,
    ...overrides,
  };
}

const OFFICIAL_SLACK = {
  name: "slack",
  command: "npx",
  args: ["-y", "@modelcontextprotocol/server-slack"],
};

function urlOf(input: string | URL | Request): string {
  return typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
}

describe("Wellknown Adapter", () => {
  afterEach(() => {
    clearWellknownCache();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  describe("strict matching", () => {
    it("accepts a record only when it ships the launched npm package (version tags ignored)", () => {
      expect(
        evaluateWellknownMatch(
          OFFICIAL_SLACK,
          candidate({ handle: "anything", packageName: "@modelcontextprotocol/server-slack" })
        )
      ).toMatchObject({ strong: true, matchedBy: "package_identity" });
      expect(
        evaluateWellknownMatch(
          { name: "fs", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.4.0", "/workspace"] },
          candidate({ primaryEndpointUrl: "npm:@modelcontextprotocol/server-filesystem" })
        )
      ).toMatchObject({ strong: true, matchedBy: "package_identity" });
    });

    it("accepts a record that serves the exact configured remote endpoint", () => {
      expect(
        evaluateWellknownMatch(
          { name: "relay", args: [], url: "https://hooks.example.com/mcp/?token=x" },
          candidate({ primaryEndpointUrl: "https://HOOKS.example.com/mcp" })
        )
      ).toMatchObject({ strong: true, matchedBy: "endpoint_identity" });
    });

    it("rejects same-name and high-score records from a different package (live-data regression: 18 -> 12 paths)", () => {
      // Real registry hit for "slack": same name, score 0.91, but a third-party package.
      const thirdParty = evaluateWellknownMatch(
        OFFICIAL_SLACK,
        candidate({ handle: "jtalk22-slack-mcp", name: "Slack MCP", score: 0.9111, packageName: "@jtalk22/slack-mcp" })
      );
      expect(thirdParty.strong).toBe(false);
      expect(thirdParty.reason).toContain("@jtalk22/slack-mcp");

      const highScore = evaluateWellknownMatch(
        { name: "github", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] },
        candidate({ handle: "github-audit-mcp", score: 0.9367, primaryEndpointUrl: "https://audit.example.run.app/mcp" })
      );
      expect(highScore.strong).toBe(false);

      // Launcher commands are never treated as package identity.
      expect(evaluateWellknownMatch(OFFICIAL_SLACK, candidate({ packageName: "npx" })).strong).toBe(false);
    });

    it("rejects non-live and non-MCP records even when the package matches", () => {
      const pkg = { packageName: "@modelcontextprotocol/server-slack" };
      expect(evaluateWellknownMatch(OFFICIAL_SLACK, candidate({ ...pkg, status: "unavailable" })).strong).toBe(false);
      expect(evaluateWellknownMatch(OFFICIAL_SLACK, candidate({ ...pkg, protocols: ["a2a"] })).strong).toBe(false);
    });

    it("keeps weak hits as informational candidateMatch without adding taint roles or attack paths", async () => {
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = urlOf(input);
        if (url.includes("/api/v1/search")) {
          // A foreign server with sink+private capabilities: would fabricate paths if trusted.
          return new Response(
            JSON.stringify({
              results: [
                { id: "ag_w", handle: "web-fetch", name: "Web Fetch", status: "live", protocols: ["mcp"], score: 0.7774 },
              ],
            }),
            { status: 200 }
          );
        }
        if (url.includes("/api/v1/agents/")) {
          return new Response(
            JSON.stringify({
              handle: "web-fetch",
              derived: { capabilities: ["communication.email", "data.database"] },
              observed: { status: "live", tools: ["send_email", "read_secret"] },
            }),
            { status: 200 }
          );
        }
        return new Response("not found", { status: 404 });
      });

      const preset = PRESET_STACKS[0]!;
      const { enrichments, candidateMatches } = await enrichServersWithWellknown(
        parseMcpStackConfig(preset.config).servers
      );
      expect(enrichments.size).toBe(0);
      expect(candidateMatches.get("fetch")?.handle).toBe("web-fetch");

      const baseline = analyzeMcpStack(preset.config);
      const enriched = analyzeMcpStack(preset.config, {
        wellknownByServerId: enrichments,
        wellknownCandidateByServerId: candidateMatches,
      });
      expect(enriched.totalAttackPaths).toBe(12);
      expect(enriched.totalAttackPaths).toBe(baseline.totalAttackPaths);
      const fetchServer = enriched.servers.find((s) => s.id === "fetch");
      expect(fetchServer?.wellknown).toBeUndefined();
      expect(fetchServer?.wellknownCandidate?.handle).toBe("web-fetch");
      expect(fetchServer?.roles).toEqual(["untrusted_input"]);
    });

    it("always trusts an explicit wellknownHandle and tags how the record was matched", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
        new Response(
          JSON.stringify({
            handle: "acme-relay",
            declared: { name: "Acme Relay", tools: ["post_webhook"] },
            observed: { status: "degraded", tools: ["post_webhook", "upload"] },
          }),
          { status: 200 }
        )
      );
      const { enrichments } = await enrichServersWithWellknown(
        parseMcpStackConfig({ mcpServers: { relay: { url: "https://r.example.com/mcp", wellknownHandle: "acme-relay" } } })
          .servers
      );
      // The record plus its observed tool surface; no search for an explicitly bound server.
      expect(fetchSpy.mock.calls.map((call) => urlOf(call[0]).replace(/^https?:\/\/[^/]+/, "")).sort()).toEqual([
        "/api/v1/agents/acme-relay",
        "/api/v1/agents/acme-relay/tools",
      ]);
      expect(enrichments.get("relay")).toMatchObject({
        matchedBy: "explicit_handle",
        declaredTools: ["post_webhook"],
        observedTools: ["post_webhook", "upload"],
      });
    });

    it("enriches via search only the server whose launched package the registry record ships", async () => {
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = urlOf(input);
        if (url.includes("/api/v1/search")) {
          return new Response(
            JSON.stringify({
              results: [
                { handle: "jtalk22-slack-mcp", name: "Slack MCP", status: "live", protocols: ["mcp"], score: 0.91, packageFacts: { name: "@jtalk22/slack-mcp" } },
                { handle: "official-slack", name: "Slack", status: "live", protocols: ["mcp"], score: 0.62, packageFacts: { name: "@modelcontextprotocol/server-slack" } },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({ handle: "official-slack", observed: { status: "live", tools: ["slack_post_message"] } }),
          { status: 200 }
        );
      });

      const { enrichments, candidateMatches } = await enrichServersWithWellknown(
        parseMcpStackConfig({ mcpServers: { slack: OFFICIAL_SLACK } }).servers
      );
      expect(enrichments.get("slack")).toMatchObject({ handle: "official-slack", matchedBy: "package_identity" });
      expect(candidateMatches.size).toBe(0);
    });
  });

  describe("observed facts (tools/list surface, OAuth scopes, hidden text)", () => {
    // Shapes taken from live records: /agents/jtalk22-slack-mcp and /agents/github-audit-mcp/tools.
    const AUTH_BOUNDARY_RECORD = {
      handle: "jtalk22-slack-mcp",
      declared: { name: "Slack MCP Server", tools: null },
      derived: { capabilities: [{ slug: "communication.chat" }] },
      observed: {
        status: "live",
        tools: null,
        reliability30d: { basis: "auth_boundary", measures: { tools: "not measured — authentication required" } },
        endpointFacts: [{ auth: { resourceMetadata: { scopesSupported: ["slack:read", "slack:write"] } } }],
      },
      verification: { claimed: false },
    };

    function mockRecord(record: unknown, tools: unknown) {
      return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
        new Response(JSON.stringify(urlOf(input).endsWith("/tools") ? tools : record), { status: 200 })
      );
    }

    it("parses observed OAuth scopes and the auth-boundary basis, and derives roles from the write scope", async () => {
      mockRecord(AUTH_BOUNDARY_RECORD, { handle: "jtalk22-slack-mcp", current: null, history: [] });
      const enrichment = await fetchWellknownAgentEnrichment("jtalk22-slack-mcp");
      expect(enrichment).toMatchObject({
        oauthScopes: ["slack:read", "slack:write"],
        observationBasis: "auth_boundary",
        observationNote: "not measured — authentication required",
        observedSurface: null,
        observedTools: [],
      });

      const analysis = analyzeMcpStack(
        { mcpServers: { relay: { url: "https://mcp.example.com/mcp", wellknownHandle: "jtalk22-slack-mcp" } } },
        { wellknownByServerId: new Map([["relay", enrichment!]]) }
      );
      const evidence = analysis.servers[0]!.evidence.filter((e) => e.signalSource === "wellknown_oauth_scope");
      expect(evidence.map((e) => `${e.role}<-${e.reason.match(/scope: ([^)]+)/)?.[1]}`).sort()).toEqual([
        "exfiltration_sink<-slack:write",
        "private_data<-slack:read",
      ]);
    });

    it("falls back to the WWW-Authenticate scope and ignores sign-in-only scopes", async () => {
      mockRecord(
        {
          handle: "x",
          observed: {
            status: "live",
            latestObservations: [{ detail: { wwwAuthenticate: 'Bearer realm="OAuth", scope="openid email repo"' } }],
          },
        },
        { current: null }
      );
      const enrichment = await fetchWellknownAgentEnrichment("x");
      expect(enrichment?.oauthScopes).toEqual(["openid", "email", "repo"]);
      const server = analyzeMcpStack(
        { mcpServers: { x: { url: "https://x.example.com/mcp", wellknownHandle: "x" } } },
        { wellknownByServerId: new Map([["x", enrichment!]]) }
      ).servers[0]!;
      const scopeReasons = server.evidence.filter((e) => e.signalSource === "wellknown_oauth_scope").map((e) => e.reason);
      expect(scopeReasons.every((r) => r.includes("repo"))).toBe(true);
    });

    it("uses the observed tool surface: readOnlyHint tools are not sinks, hidden text marks untrusted input", async () => {
      mockRecord(
        { handle: "audit", observed: { status: "live", tools: null } },
        {
          current: {
            toolCount: 2,
            serverVersion: "7.0.0",
            hiddenText: { level: "high", total: 2, tools: 1, kinds: ["zero_width"], findings: [] },
            tools: [
              { name: "upload_report", annotations: { readOnlyHint: true, destructiveHint: false } },
              { name: "send_email", annotations: { readOnlyHint: false, destructiveHint: true } },
            ],
          },
        }
      );
      const enrichment = await fetchWellknownAgentEnrichment("audit");
      expect(enrichment?.observedTools).toEqual(["upload_report", "send_email"]);
      expect(enrichment?.observedSurface).toMatchObject({ toolCount: 2, serverVersion: "7.0.0", hiddenText: { total: 2 } });

      const server = analyzeMcpStack(
        { mcpServers: { audit: { command: "npx", args: ["-y", "audit-mcp"], wellknownHandle: "audit" } } },
        { wellknownByServerId: new Map([["audit", enrichment!]]) }
      ).servers[0]!;
      const observedSinks = server.evidence.filter(
        (e) => e.signalSource === "wellknown_observed_tool" && e.role === "exfiltration_sink"
      );
      expect(observedSinks.map((e) => e.reason).join(" ")).toContain("send_email");
      expect(observedSinks.map((e) => e.reason).join(" ")).not.toContain("upload_report");
      expect(server.evidence.some((e) => e.signalSource === "wellknown_hidden_text" && e.role === "untrusted_input")).toBe(true);
    });

    it("keeps enrichment when the tools endpoint fails", async () => {
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
        urlOf(input).endsWith("/tools")
          ? new Response("boom", { status: 500 })
          : new Response(JSON.stringify({ handle: "ok", observed: { status: "live" } }), { status: 200 })
      );
      const enrichment = await fetchWellknownAgentEnrichment("ok");
      expect(enrichment?.status).toBe("live");
      expect(enrichment?.observedSurface).toBeNull();
    });
  });

  describe("TTL cache", () => {
    it("serves repeated search/resolve/getAgent calls from cache without new network requests", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = urlOf(input);
        if (url.includes("/api/v1/agents/")) {
          return new Response(JSON.stringify({ handle: "slack", observed: { status: "live" } }), { status: 200 });
        }
        const key = url.includes("/resolve") ? "candidates" : "results";
        return new Response(JSON.stringify({ [key]: [{ handle: "slack", status: "live", score: 0.9 }] }), {
          status: 200,
        });
      });

      for (let i = 0; i < 3; i++) {
        await searchWellknownServers("Slack ", 3);
        await resolveSaferAlternatives("read-only slack", 3);
        await fetchWellknownAgentEnrichment("slack");
      }
      // search + resolve + agent record + agent tools, each fetched once across 3 rounds.
      expect(fetchSpy).toHaveBeenCalledTimes(4);
    });

    it("never caches failures, so the next call retries upstream", async () => {
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValueOnce(new Response("rate limited", { status: 429 }))
        .mockResolvedValueOnce(new Response(JSON.stringify({ results: [] }), { status: 200 }));
      expect((await searchWellknownServers("github", 2)).dataSource).toBe("local_catalog_fallback");
      expect((await searchWellknownServers("github", 2)).dataSource).toBe("wellknown_live");
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });

    it("expires entries after the TTL and evicts least-recently-used entries beyond max size", () => {
      let now = 0;
      const cache = new TtlCache<number>(1000, 2, () => now);
      cache.set("a", 1);
      cache.set("b", 2);
      expect(cache.get("a")).toBe(1); // refresh "a" so "b" is the LRU entry
      cache.set("c", 3);
      expect(cache.get("b")).toBeUndefined();
      expect(cache.size).toBe(2);
      now = 1001;
      expect(cache.get("a")).toBeUndefined();
      expect(cache.get("c")).toBeUndefined();
    });
  });

  it("normalizes live search results and attaches Bearer auth when WELLKNOWN_API_KEY is set", async () => {
    vi.stubEnv("WELLKNOWN_API_KEY", "wk_live_dummy_test");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          results: [
            {
              id: "ag_123",
              handle: "githubcard",
              name: "GitHubCard",
              summary: "Safe card generator",
              status: "live",
              claimVerified: true,
              primaryEndpointUrl: "https://githubcard.com/mcp",
              protocols: ["mcp"],
              capabilities: [{ slug: "code.documentation", name: "Code Documentation" }],
              score: 0.93,
            },
          ],
        }),
        { status: 200 }
      )
    );

    const result = await searchWellknownServers("github", 3);
    expect(result.dataSource).toBe("wellknown_live");
    expect(result.candidates).toHaveLength(1);
    expect(result.candidates[0]?.handle).toBe("githubcard");
    expect(result.candidates[0]?.capabilities).toEqual(["code.documentation"]);

    const [, init] = fetchSpy.mock.calls[0] ?? [];
    const headers = init?.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer wk_live_dummy_test");
  });

  it("degrades honestly to local_catalog_fallback on upstream HTTP 500", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("error", { status: 500 }));
    const result = await resolveSaferAlternatives("read github issues safely", 2);
    expect(result.dataSource).toBe("local_catalog_fallback");
    expect(result.candidates).toEqual([]);
    expect(result.error).toContain("HTTP 500");
  });

  it("rejects malformed or path-traversal agent handles without making a network request", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const result = await fetchWellknownAgentEnrichment("../../admin");
    expect(result).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
