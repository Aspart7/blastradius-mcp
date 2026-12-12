import { NextResponse } from "next/server";
import { getPublicCapabilities } from "@/lib/config/env";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({
    status: "ok",
    service: "blastradius",
    version: "0.1.0",
    timestamp: new Date().toISOString(),
    adapters: getPublicCapabilities(),
  });
}
