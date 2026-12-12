import { afterEach, describe, expect, it, vi } from "vitest";
import { generateRiskNarrative } from "@/lib/adapters/gemini";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById } from "@/lib/presets/stacks";

describe("Gemini Risk Narrative Adapter", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("returns deterministic template narrative when GEMINI_API_KEY is unset", async () => {
    vi.stubEnv("GEMINI_API_KEY", "");
    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });

    const narrative = await generateRiskNarrative(analysis);
    expect(narrative.mode).toBe("deterministic_template");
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
    expect(narrative.executiveSummary).toContain("multi-server exfiltration chains");

    const [url, init] = fetchSpy.mock.calls[0] ?? [];
    expect(String(url)).not.toContain(fakeKey);
    expect(String(url)).not.toContain("?key=");
    const headers = init?.headers as Record<string, string>;
    expect(headers["x-goog-api-key"]).toBe(fakeKey);
  });

  it("falls back cleanly to deterministic_template on upstream HTTP 429", async () => {
    vi.stubEnv("GEMINI_API_KEY", "AIzaSy_DUMMY_RATE_LIMIT");
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("rate limited", { status: 429 })
    );

    const preset = getPresetById("exec-inbox-leak")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const narrative = await generateRiskNarrative(analysis);

    expect(narrative.mode).toBe("deterministic_template");
    expect(narrative.executiveSummary).toContain("BlastRadius detected");
  });
});
