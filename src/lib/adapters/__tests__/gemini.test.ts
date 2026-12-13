import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildGenerationConfig,
  clearNarrativeCache,
  geminiModelChain,
  generateRiskNarrative,
} from "@/lib/adapters/gemini";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById } from "@/lib/presets/stacks";

describe("Gemini Risk Narrative Adapter", () => {
  afterEach(() => {
    clearNarrativeCache();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("serves a repeat of the same analysis from cache and never caches failures", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_CACHE");
    vi.stubEnv("GEMINI_MODEL", "gemini-2.5-flash");
    const analysis = analyzeMcpStack(getPresetById("exec-inbox-leak")!.config);
    const chain = geminiModelChain("gemini-2.5-flash").length;
    let quotaExhausted = true;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      quotaExhausted
        ? new Response("rate limited", { status: 429 })
        : new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: "Inbox chains are cut." }] } }] }), {
            status: 200,
          })
    );

    expect((await generateRiskNarrative(analysis)).fallbackReason).toBe("http_429");
    expect(fetchSpy).toHaveBeenCalledTimes(chain);
    quotaExhausted = false;
    const live = await generateRiskNarrative(analysis);
    expect(live).toMatchObject({ mode: "gemini_live", executiveSummary: "Inbox chains are cut." });
    expect(live.cached).toBeUndefined();

    const repeat = await generateRiskNarrative(analysis);
    expect(repeat).toMatchObject({ mode: "gemini_live", executiveSummary: "Inbox chains are cut.", cached: true });
    expect(fetchSpy).toHaveBeenCalledTimes(chain + 1);
  });

  it("falls through to the next model on 429/503/500 and reports which one answered", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_CHAIN");
    vi.stubEnv("GEMINI_MODEL", "gemini-2.5-flash");
    expect(geminiModelChain("gemini-2.5-flash")).toEqual([
      "gemini-2.5-flash",
      "gemini-3.5-flash-lite",
      "gemini-3.8-flash",
      "gemini-2.5-flash-lite",
    ]);
    // The configured model is never tried twice when it is also in the fallback list.
    expect(geminiModelChain("gemini-3.8-flash")).toEqual(["gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-2.5-flash-lite"]);

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("quota", { status: 429 }))
      .mockResolvedValueOnce(new Response("overloaded", { status: 503 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: "Gate slack." }] } }] }), { status: 200 })
      );
    const narrative = await generateRiskNarrative(analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config));
    expect(narrative).toMatchObject({ mode: "gemini_live", executiveSummary: "Gate slack.", model: "gemini-3.8-flash" });
    expect(fetchSpy.mock.calls.map(([url]) => String(url).match(/models\/([^:]+)/)?.[1])).toEqual([
      "gemini-2.5-flash",
      "gemini-3.5-flash-lite",
      "gemini-3.8-flash",
    ]);
  });

  it("does not retry other models on a request error such as 400", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_400");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("bad", { status: 400 }));
    const narrative = await generateRiskNarrative(analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config));
    expect(narrative.fallbackReason).toBe("http_400");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("returns deterministic template narrative when GEMINI_API_KEY is unset", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });

    const narrative = await generateRiskNarrative(analysis);
    expect(narrative.mode).toBe("deterministic_template");
    expect(narrative.fallbackReason).toBe("unset");
    expect(narrative.headline).toContain(`${analysis.totalAttackPaths}`);
    expect(narrative.reviewerChecklist.length).toBe(analysis.minCut.checkpoints.length);
  });

  it("returns safe deterministic narrative for zero-path stacks", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    const preset = getPresetById("read-only-research")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });

    const narrative = await generateRiskNarrative(analysis);
    expect(narrative.mode).toBe("deterministic_template");
    expect(narrative.headline).toContain("No Lethal Trifecta");
    expect(narrative.reviewerChecklist.length).toBeGreaterThanOrEqual(1);
  });

  it("sends GEMINI_API_KEY via x-goog-api-key header (never in URL query) on live calls", async () => {
    const fakeKey = "AIzaSy_DUMMY_TEST_KEY_DO_NOT_LEAK";
    vi.stubEnv("GEMINI_API_KEY", fakeKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: "This stack exposes multi-server exfiltration chains that are severed by gating outbound sinks.",
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 }
      )
    );

    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const narrative = await generateRiskNarrative(analysis);

    expect(narrative.mode).toBe("gemini_live");
    expect(narrative.fallbackReason).toBeUndefined();
    expect(narrative.executiveSummary).toContain("multi-server exfiltration chains");

    const [url, init] = fetchSpy.mock.calls[0] ?? [];
    expect(String(url)).not.toContain(fakeKey);
    expect(String(url)).not.toContain("?key=");
    const headers = init?.headers as Record<string, string>;
    expect(headers["x-goog-api-key"]).toBe(fakeKey);
  });

  it("falls back cleanly to deterministic_template on upstream HTTP 429", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_RATE_LIMIT");
    // Every model in the chain is rate-limited.
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("rate limited", { status: 429 }));

    const preset = getPresetById("exec-inbox-leak")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const narrative = await generateRiskNarrative(analysis);

    expect(narrative.mode).toBe("deterministic_template");
    expect(narrative.fallbackReason).toBe("http_429");
    expect(narrative.executiveSummary).toContain("BlastRadius detected");
  });

  it("keeps reasoning minimal per model family so narratives return within the timeout", () => {
    expect(buildGenerationConfig("gemini-3.5-flash")).toMatchObject({ thinkingConfig: { thinkingLevel: "low" } });
    expect(buildGenerationConfig("gemini-4-argon")).toMatchObject({ thinkingConfig: { thinkingLevel: "low" } });
    expect(buildGenerationConfig("gemini-2.5-flash")).toMatchObject({ thinkingConfig: { thinkingBudget: 0 } });
    expect(buildGenerationConfig("gemini-2.5-flash-lite")).toMatchObject({ thinkingConfig: { thinkingBudget: 0 } });
    // 2.5 Pro cannot disable thinking; never send both knobs (the API rejects that with 400).
    const pro = buildGenerationConfig("gemini-2.5-pro");
    expect(pro.thinkingConfig).toBeUndefined();
    expect(pro.maxOutputTokens).toBeGreaterThanOrEqual(1024);
  });

  it("joins multi-part answers and ignores thought parts", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_PARTS");
    vi.stubEnv("GEMINI_MODEL", "gemini-3.5-flash");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          candidates: [
            { content: { parts: [{ text: "internal reasoning", thought: true }, { text: "Two chains " }, { text: "are cut." }] } },
          ],
        }),
        { status: 200 }
      )
    );
    const narrative = await generateRiskNarrative(analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config));
    expect(narrative.mode).toBe("gemini_live");
    expect(narrative.executiveSummary).toBe("Two chains are cut.");
    const body = JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body)) as { generationConfig: Record<string, unknown> };
    expect(body.generationConfig).toMatchObject({ thinkingConfig: { thinkingLevel: "low" } });
  });

  it("reports network_unreachable / timeout without leaking the key", async () => {
    const key = "AIzaSy_DUMMY_NETWORK";
    vi.stubEnv("GEMINI_API_KEY", key);
    const analysis = analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config);

    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("fetch failed"));
    const offline = await generateRiskNarrative(analysis);
    expect(offline.fallbackReason).toBe("network_unreachable");
    expect(JSON.stringify(offline)).not.toContain(key);

    const timeoutError = new Error("timed out");
    timeoutError.name = "TimeoutError";
    // Every model in the chain times out.
    const timeoutSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(timeoutError);
    const slow = await generateRiskNarrative(analysis);
    expect(slow.mode).toBe("deterministic_template");
    expect(slow.fallbackReason).toBe("timeout");
    expect(timeoutSpy.mock.calls.length).toBeGreaterThan(1);
  });

  it("moves on to the next model when the primary model times out", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_SLOW_PRIMARY");
    vi.stubEnv("GEMINI_MODEL", "gemini-3.5-flash");
    const timeoutError = new Error("timed out");
    timeoutError.name = "TimeoutError";
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(timeoutError)
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: "Two gates cut every chain." }] } }] }), {
          status: 200,
        })
      );
    const narrative = await generateRiskNarrative(analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config));
    expect(narrative.mode).toBe("gemini_live");
    expect(narrative.model).toBe("gemini-3.5-flash-lite");
    expect(narrative.executiveSummary).toBe("Two gates cut every chain.");
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain("gemini-3.5-flash:generateContent");
    expect(String(fetchSpy.mock.calls[1]?.[0])).toContain("gemini-3.5-flash-lite:generateContent");
  });
});
