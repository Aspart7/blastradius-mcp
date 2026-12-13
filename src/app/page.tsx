import { unstable_cache } from "next/cache";
import { after } from "next/server";
import { Workbench, type InitialAnalysis } from "@/components/Workbench";
import type { AnalyzeResponse } from "@/components/types";
import { getPublicCapabilities } from "@/lib/config/env";
import { PRESET_STACKS } from "@/lib/presets/stacks";
import { runFullAnalysis } from "@/lib/server/runAnalysis";

export const dynamic = "force-dynamic";

const DEFAULT_PRESET = PRESET_STACKS[0];
const FIRST_PAINT_WAIT_MS = 1500;

/**
 * The live analysis of the default preset, shared across requests for 5 minutes (stale-while-revalidate),
 * so the first screen does not wait ~10 s for Wellknown, Gemini and the alternative re-analysis. It is the
 * same pipeline as /api/analyze; the client labels it with its time and refreshes it in the background.
 */
const getDefaultAnalysis = unstable_cache(
  async (): Promise<InitialAnalysis | null> => {
    if (!DEFAULT_PRESET) return null;
    const data = await runFullAnalysis({
      stackId: DEFAULT_PRESET.id,
      rawConfig: DEFAULT_PRESET.config as unknown as Record<string, unknown>,
      enrichWithWellknown: true,
      includeNarrative: true,
      includeAlternatives: true,
    });
    return { data: data as unknown as AnalyzeResponse, cachedAt: new Date().toISOString() };
  },
  ["default-preset-analysis", DEFAULT_PRESET?.id ?? "none", "v1"],
  { revalidate: 300 }
);

export default async function HomePage() {
  const pending = getDefaultAnalysis().catch(() => null);
  const initial = await Promise.race([
    pending,
    new Promise<null>((resolve) => setTimeout(() => resolve(null), FIRST_PAINT_WAIT_MS)),
  ]);
  // A cold cache still fills after the response, so the next visitor gets the instant first screen.
  if (!initial) after(() => pending.then(() => undefined));

  // Only secret-free capability flags cross to the client (booleans, modes, slug, model name).
  return (
    <Workbench presets={PRESET_STACKS} initialCapabilities={getPublicCapabilities()} initialAnalysis={initial} />
  );
}
