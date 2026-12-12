import { NextResponse } from "next/server";
import { searchWellknownServers } from "@/lib/adapters/wellknown";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const q = (searchParams.get("q") ?? "").trim().slice(0, 120);

  if (!q) {
    return NextResponse.json(
      { error: "Query parameter 'q' is required and must be non-empty." },
      { status: 400 }
    );
  }

  const rawLimit = searchParams.get("limit");
  const parsedLimit = rawLimit ? Number.parseInt(rawLimit, 10) : 6;
  const limit = Number.isFinite(parsedLimit) ? Math.min(10, Math.max(1, parsedLimit)) : 6;

  const result = await searchWellknownServers(q, limit);
  return NextResponse.json(result, { status: 200 });
}
