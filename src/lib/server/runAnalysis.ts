import { generateRiskNarrative } from "@/lib/adapters/gemini";
import { verifySaferAlternatives, type VerifiedSaferCandidate } from "@/lib/adapters/saferAlternatives";
import { enrichServersWithWellknown, resolveSaferAlternatives } from "@/lib/adapters/wellknown";
import { getPublicCapabilities } from "@/lib/config/env";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig } from "@/lib/engine/parser";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { buildTrustReceipt } from "@/lib/engine/receipt";
import type { RawStackInput, WellknownCandidateMatch, WellknownEnrichment } from "@/lib/engine/types";

export interface SaferAlternativeGroup {
  forServerId: string;
  forServerName: string;
  dataSource: "wellknown_live" | "local_catalog_fallback";
  /** Only candidates that re-analysis proved lower-risk for this stack, safest first. */
  candidates: VerifiedSaferCandidate[];
  /** How many registry suggestions were checked before filtering. */
  checkedCount: number;
}

export interface RunAnalysisInput {
  stackId?: string;
  rawConfig: string | Record<string, unknown>;
  enrichWithWellknown: boolean;
  includeNarrative: boolean;
  includeAlternatives: boolean;
}

/** The full /api/analyze pipeline. Throws StackParseError for invalid configs. */
export async function runFullAnalysis(input: RunAnalysisInput) {
  const { stackId, enrichWithWellknown, includeNarrative, includeAlternatives } = input;
  const rawConfig = input.rawConfig as RawStackInput;
  const parsedStack = parseMcpStackConfig(rawConfig);
  const { enrichments, candidateMatches } = enrichWithWellknown
    ? await enrichServersWithWellknown(parsedStack.servers)
    : {
        enrichments: new Map<string, WellknownEnrichment>(),
        candidateMatches: new Map<string, WellknownCandidateMatch>(),
      };

  const analysis = analyzeMcpStack(rawConfig, {
    stackId,
    wellknownByServerId: enrichments,
    wellknownCandidateByServerId: candidateMatches,
  });
  const policy = buildHumanOversightPolicy(analysis);
  const trustReceipt = buildTrustReceipt(analysis, policy);

  const checkpointTargets = analysis.minCut.checkpoints.slice(0, 3);
  const fallbackTargets =
    checkpointTargets.length > 0
      ? checkpointTargets.map((cp) => ({ id: cp.serverId, name: cp.serverName }))
      : analysis.servers
          .filter((s) => s.roles.includes("exfiltration_sink"))
          .slice(0, 3)
          .map((s) => ({ id: s.id, name: s.name }));
  // Registry handles bound to each target, so a server is never offered as its own replacement.
  const boundHandles = new Map(
    analysis.servers.map((s) => [
      s.id,
      new Set([s.wellknown?.handle, s.wellknownHandle].filter((h): h is string => Boolean(h)).map((h) => h.toLowerCase())),
    ])
  );

  const [narrative, saferAlternatives] = await Promise.all([
    includeNarrative ? generateRiskNarrative(analysis) : Promise.resolve(null),
    includeAlternatives && fallbackTargets.length > 0
      ? Promise.all(
          fallbackTargets.map(async (target): Promise<SaferAlternativeGroup> => {
            const resolved = await resolveSaferAlternatives(
              `read-only safe alternative to ${target.name} mcp server`,
              4
            );
            const own = boundHandles.get(target.id) ?? new Set<string>();
            const suggested = resolved.candidates.filter((c) => !own.has(c.handle.toLowerCase())).slice(0, 3);
            // Each suggestion is swapped in and the stack re-analyzed; only strictly safer ones stay.
            const verified = await verifySaferAlternatives({
              rawConfig,
              base: analysis,
              targetName: target.name,
              candidates: suggested,
              enrichments,
              candidateMatches,
            });
            return {
              forServerId: target.id,
              forServerName: target.name,
              dataSource: resolved.dataSource,
              candidates: verified,
              checkedCount: suggested.length,
            };
          })
        )
      : Promise.resolve([] as SaferAlternativeGroup[]),
  ]);

  return {
    analysis,
    policy,
    trustReceipt,
    narrative,
    saferAlternatives,
    capabilities: getPublicCapabilities(),
  };
}

export type FullAnalysisResult = Awaited<ReturnType<typeof runFullAnalysis>>;
