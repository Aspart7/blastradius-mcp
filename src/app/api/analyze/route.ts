import { NextResponse } from "next/server";
import { z } from "zod";
import { StackParseError } from "@/lib/engine/parser";
import { runFullAnalysis } from "@/lib/server/runAnalysis";

export type { SaferAlternativeGroup } from "@/lib/server/runAnalysis";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const AnalyzeRouteRequestSchema = z.object({
  stackId: z.string().trim().min(1).max(80).optional(),
  rawConfig: z.union([z.string().max(65536), z.record(z.unknown())]),
  enrichWithWellknown: z.boolean().optional().default(true),
  includeNarrative: z.boolean().optional().default(true),
  includeAlternatives: z.boolean().optional().default(true),
});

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

  try {
    return NextResponse.json(await runFullAnalysis(parsedBody.data), { status: 200 });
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