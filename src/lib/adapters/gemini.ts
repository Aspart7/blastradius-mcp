import { createHash } from "node:crypto";
import { TtlCache } from "@/lib/cache/ttlCache";
import { getEnv } from "@/lib/config/env";
import type { BlastRadiusAnalysis } from "@/lib/engine/types";

export interface NarrativeSummary {
  mode: "gemini_live" | "deterministic_template";
  headline: string;
  executiveSummary: string;
  reviewerChecklist: string[];
  /**
   * Secret-free diagnostic for why the template was used: "unset", "http_<status>",
   * "timeout", "network_unreachable", or "empty_response". Absent in gemini_live mode.
   */
  fallbackReason?: string;
  /** True when this live Gemini answer was generated earlier for the identical prompt and served from cache. */
  cached?: boolean;
  /** The Gemini model that wrote the live summary (a fallback model when the primary was busy). */
  model?: string;
}

/** Tried in order after the configured model when it is rate-limited or unavailable. */
export const GEMINI_FALLBACK_MODELS = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-2.5-flash-lite"] as const;

/** Statuses that say "this model, right now" rather than "this request": worth another model. */
const RETRYABLE_STATUS = new Set([404, 429, 500, 503]);

export function geminiModelChain(primary: string): string[] {
  return [...new Set([primary, ...GEMINI_FALLBACK_MODELS])];
}

/**
 * Live answers per (model, prompt): the prompt holds only server names, roles and counts, so an
 * identical analysis (a judge re-clicking a preset) reuses the answer instead of spending quota.
 * Failures are never cached.
 */
const narrativeCache = new TtlCache<string>(30 * 60_000, 100);

export function clearNarrativeCache(): void {
  narrativeCache.clear();
}

/** Total time for the whole model chain; narratives are short, so one fast answer fits easily. */
const GEMINI_TIMEOUT_MS = 18_000;
/** Per model: a model that has not answered by then is slow right now, so the next one gets a turn. */
const GEMINI_ATTEMPT_TIMEOUT_MS = 5_500;
const GEMINI_MAX_OUTPUT_TOKENS = 1024;

/**
 * Keeps reasoning minimal so the 2-sentence summary returns fast:
 * Gemini 3+/4 accept `thinkingLevel: "low"` (thinking cannot be fully disabled there);
 * Gemini 2.5 Flash / Flash-Lite disable thinking with `thinkingBudget: 0`; other models use defaults.
 */
export function buildGenerationConfig(model: string): Record<string, unknown> {
  const base = { temperature: 0.2, maxOutputTokens: GEMINI_MAX_OUTPUT_TOKENS };
  const name = model.toLowerCase();
  if (/^gemini-(?:[3-9]|\d{2,})/.test(name)) {
    return { ...base, thinkingConfig: { thinkingLevel: "low" } };
  }
  if (/^gemini-2\.5-flash/.test(name)) {
    return { ...base, thinkingConfig: { thinkingBudget: 0 } };
  }
  return base;
}

function classifyFetchError(error: unknown): string {
  if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
    return "timeout";
  }
  return "network_unreachable";
}

function buildDeterministicNarrative(analysis: BlastRadiusAnalysis): NarrativeSummary {
  const pathCount = analysis.totalAttackPaths;
  const cpCount = analysis.minCut.checkpoints.length;

  if (pathCount === 0) {
    return {
      mode: "deterministic_template",
      headline: `No Lethal Trifecta exfiltration paths detected (${analysis.riskGrade}).`,
      executiveSummary: `Analyzed ${analysis.servers.length} MCP server(s). Because no complete Untrusted Input → Private Data → External Sink chain exists, this stack does not require emergency egress gates.`,
      reviewerChecklist: [
        "Keep read-only flags enforced on local data and search servers.",
        "Re-run BlastRadius before adding any outbound messaging, webhook, or shell MCP server.",
      ],
    };
  }

  const topPath = analysis.attackPaths[0];
  const checkpointNames = analysis.minCut.checkpoints.map((c) => `"${c.serverName}"`).join(", ");

  return {
    mode: "deterministic_template",
    headline: `${pathCount} Lethal Trifecta path(s) cut by ${cpCount} minimal human checkpoint(s).`,
    executiveSummary: `BlastRadius detected ${pathCount} compositional attack chain(s) across ${analysis.servers.length} servers (Blast Radius Score: ${analysis.blastRadiusScore}/100, ${analysis.riskGrade}). Top chain: ${topPath?.title ?? "multi-server exfiltration"}. Placing human approval gates on ${checkpointNames} blocks 100% of lethal exfiltration paths while reducing human prompt fatigue by ${analysis.minCut.frictionReductionPct}%.`,
    reviewerChecklist: analysis.minCut.checkpoints.map(
      (cp) => `Gate "${cp.serverName}": ${cp.suggestedGateAction} (severs ${cp.pathsSevered} path(s)).`
    ),
  };
}

/**
 * Generates an executive summary and reviewer checklist.
 * Uses the configured GEMINI_MODEL (then the fallback chain on 429/503/500/404 or a 5.5 s per-model
 * timeout, within one 18 s budget) only when GEMINI_API_KEY is set; otherwise returns a deterministic template with honest
 * mode provenance.
 */
export async function generateRiskNarrative(
  analysis: BlastRadiusAnalysis
): Promise<NarrativeSummary> {
  const template = buildDeterministicNarrative(analysis);
  const fallbackWith = (fallbackReason: string): NarrativeSummary => ({ ...template, fallbackReason });
  const { geminiApiKey, geminiModel } = getEnv();

  if (!geminiApiKey) {
    return fallbackWith("unset");
  }

  const prompt = [
    "You are an AI security architect summarizing a Multi-MCP Lethal Trifecta analysis.",
    "Write a concise 2-sentence executive summary (no markdown headings, no bullet lists).",
    `Servers: ${analysis.servers.map((s) => `${s.name} [${s.roles.join(",")}]`).join("; ")}`,
    `Lethal paths: ${analysis.totalAttackPaths}, Score: ${analysis.blastRadiusScore}/100 (${analysis.riskGrade})`,
    `Min-Cut checkpoints: ${analysis.minCut.checkpoints.map((c) => c.serverName).join(", ") || "none"}`,
    `Friction reduction: ${analysis.minCut.frictionReductionPct}%`,
  ].join("\n");

  const cacheKey = createHash("sha256").update(`${geminiModel}\n${prompt}`).digest("hex");
  const cached = narrativeCache.get(cacheKey);
  if (cached) {
    const { model, text } = JSON.parse(cached) as { model: string; text: string };
    return { ...template, mode: "gemini_live", executiveSummary: text, model, cached: true };
  }

  const deadline = Date.now() + GEMINI_TIMEOUT_MS;
  let lastReason = "timeout";
  for (const model of geminiModelChain(geminiModel)) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return fallbackWith("timeout");
    try {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": geminiApiKey,
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: buildGenerationConfig(model),
        }),
        signal: AbortSignal.timeout(Math.min(remaining, GEMINI_ATTEMPT_TIMEOUT_MS)),
      });

      if (!res.ok) {
        lastReason = `http_${res.status}`;
        if (RETRYABLE_STATUS.has(res.status)) continue;
        return fallbackWith(lastReason);
      }
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }>;
      };
      const text = (data.candidates?.[0]?.content?.parts ?? [])
        .filter((part) => !part.thought && typeof part.text === "string")
        .map((part) => part.text)
        .join("")
        .trim();
      if (!text) return fallbackWith("empty_response");

      narrativeCache.set(cacheKey, JSON.stringify({ model, text }));
      return { ...template, mode: "gemini_live", executiveSummary: text, model };
    } catch (error) {
      const reason = classifyFetchError(error);
      // A slow model gets replaced by the next one; a network failure would fail for every model alike.
      if (reason === "timeout") {
        lastReason = reason;
        continue;
      }
      return fallbackWith(reason);
    }
  }
  return fallbackWith(lastReason);
}
