import { afterEach, describe, expect, it, vi } from "vitest";
import {
  fetchWellknownAgentEnrichment,
  resolveSaferAlternatives,
  searchWellknownServers,
} from "@/lib/adapters/wellknown";

describe("Wellknown Adapter", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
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
