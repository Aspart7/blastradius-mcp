import { NextResponse } from "next/server";
import { z } from "zod";
import { generateRiskNarrative } from "@/lib/adapters/gemini";
import {
  fetchWellknownAgentEnrichment,
  resolveSaferAlternatives,
  searchWellknownServers,
  type WellknownSearchCandidate,
} from "@/lib/adapters/wellknown";
import { getPublicCapabilities } from "@/lib/config/env";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig, StackParseError } from "@/lib/engine/parser";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { buildTrustReceipt } from "@/lib/engine/receipt";
import type { ParsedServerConfig, WellknownEnrichment } from "@/lib/engine/types";

export const dynamic = "force-dynamic";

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
  candidates: WellknownSearchCandidate[];
}

async function enrichServersWithWellknown(
  servers: ParsedServerConfig[]
): Promise<Map<string, WellknownEnrichment>> {
  const targetServers = servers.slice(0, 6);
  const enrichments = await Promise.all(
    targetServers.map(async (server): Promise<[string, WellknownEnrichment | null]> => {
      if (server.wellknownHandle) {
        const direct = await fetchWellknownAgentEnrichment(server.wellknownHandle);
        return [server.id, direct];
      }

      const searchRes = await searchWellknownServers(server.name, 1);
      const topHandle = searchRes.candidates[0]?.handle;
      if (!topHandle) {
        return [server.id, null];
      }
      const enriched = await fetchWellknownAgentEnrichment(topHandle);
      return [server.id, enriched];
    })
  );

  const map = new Map<string, WellknownEnrichment>();
  for (const [serverId, enrichment] of enrichments) {
    if (enrichment) {
      map.set(serverId, enrichment);
    }
  }
  return map;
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
    const wellknownByServerId = enrichWithWellknown
      ? await enrichServersWithWellknown(parsedStack.servers)
      : new Map<string, WellknownEnrichment>();

    const analysis = analyzeMcpStack(rawConfig, {
      stackId,
      wellknownByServerId,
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

    const [narrative, saferAlternatives] = await Promise.all([
      includeNarrative ? generateRiskNarrative(analysis) : Promise.resolve(null),
      includeAlternatives && fallbackTargets.length > 0
        ? Promise.all(
            fallbackTargets.map(async (target): Promise<SaferAlternativeGroup> => {
              const resolved = await resolveSaferAlternatives(
                `read-only safe alternative to ${target.name} mcp server`,
                3
              );
              return {
                forServerId: target.id,
                forServerName: target.name,
                dataSource: resolved.dataSource,
                candidates: resolved.candidates,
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
