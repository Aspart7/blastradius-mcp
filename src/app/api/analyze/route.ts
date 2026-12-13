import { NextResponse } from "next/server";
import { z } from "zod";
import { generateRiskNarrative } from "@/lib/adapters/gemini";
import { verifySaferAlternatives, type VerifiedSaferCandidate } from "@/lib/adapters/saferAlternatives";
import { enrichServersWithWellknown, resolveSaferAlternatives } from "@/lib/adapters/wellknown";
import { getPublicCapabilities } from "@/lib/config/env";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig, StackParseError } from "@/lib/engine/parser";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { buildTrustReceipt } from "@/lib/engine/receipt";
import type { WellknownCandidateMatch, WellknownEnrichment } from "@/lib/engine/types";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const AnalyzeRouteRequestSchema = z.object({
  stackId: z.string().trim().min(1).max(80).optional(),
  rawConfig: z.union([z.string().max(65536), z.record(z.unknown())]),
  enrichWithWellknown: z.boolean().optional().default(true),
  includeNarrative: z.boolean().optional().default(true),
  includeAlternatives: z.boolean().optional().default(true),
});

export interface SaferAlternativeGroup {
  forServerId: string;
  forServerName: string;
  dataSource: "wellknown_live" | "local_catalog_fallback";
  /** Only candidates that re-analysis proved lower-risk for this stack, safest first. */
  candidates: VerifiedSaferCandidate[];
  /** How many registry suggestions were checked before filtering. */
  checkedCount: number;
}

export async function POST(request: Request) {
  let jsonBody: unknown;
  try {
    jsonBody = await request.json();
  } catch {
    return NextResponse.json({ error: "Request body must be valid JSON." }, { status: 400 });
  }

  const parsedBody = AnalyzeRouteRequestSchema.safeParse(jsonBody);
  if (!parsedBody.success) {
    return NextResponse.json(
      { error: "Invalid request payload.", details: parsedBody.error.flatten() },
      { status: 400 }
    );
  }

  const { stackId, rawConfig, enrichWithWellknown, includeNarrative, includeAlternatives } =
    parsedBody.data;

  try {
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

    return NextResponse.json(
      {
        analysis,
        policy,
        trustReceipt,
        narrative,
        saferAlternatives,
        capabilities: getPublicCapabilities(),
      },
      { status: 200 }
    );
  } catch (error) {
    if (error instanceof StackParseError) {
      return NextResponse.json({ error: error.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: "Unexpected error while analyzing MCP stack." },
      { status: 500 }
    );
  }
}
