import { NextResponse } from "next/server";
import { z } from "zod";
import { simulateBlastRadiusCanary } from "@/lib/adapters/sandcovery";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { StackParseError } from "@/lib/engine/parser";
import { clientIdFromRequest, tryConsumeLiveSandboxRun } from "@/lib/security/rateLimit";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const SimulateRouteRequestSchema = z.object({
  stackId: z.string().trim().min(1).max(80).optional(),
  rawConfig: z.union([z.string().max(65536), z.record(z.unknown())]),
});

export async function POST(request: Request) {
  let jsonBody: unknown;
  try {
    jsonBody = await request.json();
  } catch {
    return NextResponse.json({ error: "Request body must be valid JSON." }, { status: 400 });
  }

  const parsedBody = SimulateRouteRequestSchema.safeParse(jsonBody);
  if (!parsedBody.success) {
    return NextResponse.json(
      { error: "Invalid request payload.", details: parsedBody.error.flatten() },
      { status: 400 }
    );
  }

  const { stackId, rawConfig } = parsedBody.data;

  try {
    const analysis = analyzeMcpStack(rawConfig, { stackId });
    const clientId = clientIdFromRequest(request);
    const receipt = await simulateBlastRadiusCanary(analysis, {
      liveRunGuard: () => tryConsumeLiveSandboxRun(clientId),
    });

    return NextResponse.json(
      {
        receipt,
        summary: {
          stackId: analysis.stackId,
          blastRadiusScore: analysis.blastRadiusScore,
          riskGrade: analysis.riskGrade,
          totalAttackPaths: analysis.totalAttackPaths,
          checkpointCount: analysis.minCut.checkpoints.length,
        },
      },
      { status: 200 }
    );
  } catch (error) {
    if (error instanceof StackParseError) {
      return NextResponse.json({ error: error.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: "Unexpected error while simulating blast radius." },
      { status: 500 }
    );
  }
}
