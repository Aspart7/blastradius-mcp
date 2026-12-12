import { NextResponse } from "next/server";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { buildMcpDiscoveryDocument, createBlastRadiusMcpServer } from "@/lib/mcp/server";
import { clientIdFromRequest } from "@/lib/security/rateLimit";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";
export const maxDuration = 60;

/** mcp.json is capped at 64 KB; allow headroom for JSON-RPC framing and string escaping. */
const MAX_MCP_REQUEST_BYTES = 256 * 1024;

const ALLOW_HEADER = "GET, POST";

/**
 * Hosted remote MCP server (Streamable HTTP, stateless). A fresh server + transport pair is built per
 * request because a stateless transport must never be reused across requests (JSON-RPC id collisions).
 */
export async function POST(request: Request): Promise<Response> {
  const server = createBlastRadiusMcpServer({ clientId: clientIdFromRequest(request) });
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
    maxRequestBodySize: MAX_MCP_REQUEST_BYTES,
  });

  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } catch {
    return NextResponse.json(
      {
        jsonrpc: "2.0",
        error: { code: -32603, message: "Internal MCP server error." },
        id: null,
      },
      { status: 500 }
    );
  } finally {
    await server.close().catch(() => undefined);
  }
}

/**
 * GET returns a human/agent-readable discovery document. This stateless server offers no standalone
 * SSE stream, so an SSE-only GET (MCP client listening for server-initiated messages) gets 405 per spec.
 */
export async function GET(request: Request): Promise<Response> {
  const accept = request.headers.get("accept") ?? "";
  if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
    return new Response(null, { status: 405, headers: { Allow: ALLOW_HEADER } });
  }

  const endpointUrl = new URL("/api/mcp", request.url).toString();
  return NextResponse.json(buildMcpDiscoveryDocument(endpointUrl), { status: 200 });
}

export async function DELETE(): Promise<Response> {
  return new Response(null, { status: 405, headers: { Allow: ALLOW_HEADER } });
}
