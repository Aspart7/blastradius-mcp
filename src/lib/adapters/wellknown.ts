import { getEnv } from "@/lib/config/env";
import type { ParsedServerConfig, WellknownEnrichment } from "@/lib/engine/types";

export interface WellknownSearchCandidate {
  id: string;
  handle: string;
  name: string;
  summary: string;
  status: string;
  claimVerified: boolean;
  primaryEndpointUrl: string | null;
  protocols: string[];
  capabilities: string[];
  score: number;
}

export interface WellknownSearchResponse {
  query: string;
  dataSource: "wellknown_live" | "local_catalog_fallback";
  candidates: WellknownSearchCandidate[];
  error?: string;
}

export interface WellknownResolveResponse {
  need: string;
  dataSource: "wellknown_live" | "local_catalog_fallback";
  candidates: WellknownSearchCandidate[];
  error?: string;
}

const REQUEST_TIMEOUT_MS = 15000;

function buildHeaders(includeJsonContentType = false): Record<string, string> {
  const { wellknownApiKey } = getEnv();
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (includeJsonContentType) {
    headers["Content-Type"] = "application/json";
  }
  if (wellknownApiKey) {
    headers["Authorization"] = `Bearer ${wellknownApiKey}`;
  }
  return headers;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function extractCapabilitySlugs(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const slugs: string[] = [];
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) {
      slugs.push(item.trim());
      continue;
    }
    const obj = asRecord(item);
    if (obj) {
      const slug = asString(obj.slug) || asString(obj.name);
      if (slug) slugs.push(slug);
    }
  }
  return slugs;
}

function normalizeCandidate(raw: unknown): WellknownSearchCandidate | null {
  const obj = asRecord(raw);
  if (!obj) return null;
  const handle = asString(obj.handle);
  if (!handle) return null;

  return {
    id: asString(obj.id, handle),
    handle,
    name: asString(obj.name, handle),
    summary: asString(obj.summary),
    status: asString(obj.status, "unknown"),
    claimVerified: obj.claimVerified === true,
    primaryEndpointUrl: typeof obj.primaryEndpointUrl === "string" ? obj.primaryEndpointUrl : null,
    protocols: Array.isArray(obj.protocols)
      ? obj.protocols.filter((p): p is string => typeof p === "string")
      : [],
    capabilities: extractCapabilitySlugs(obj.capabilities),
    score: typeof obj.score === "number" ? obj.score : 0,
  };
}

/**
 * Searches the live Wellknown registry (works anonymously at 30 req/min or authenticated at 120 req/min).
 * Fails softly to an empty fallback with honest dataSource provenance on network/upstream error.
 */
export async function searchWellknownServers(
  query: string,
  limit = 5
): Promise<WellknownSearchResponse> {
  const cleanQuery = query.trim().slice(0, 120);
  if (!cleanQuery) {
    return { query: "", dataSource: "local_catalog_fallback", candidates: [] };
  }

  const boundedLimit = Math.min(10, Math.max(1, Math.floor(limit)));
  const { wellknownBaseUrl } = getEnv();
  const url = `${wellknownBaseUrl}/api/v1/search?q=${encodeURIComponent(cleanQuery)}&limit=${boundedLimit}`;

  try {
    const res = await fetch(url, {
      method: "GET",
      headers: buildHeaders(false),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      cache: "no-store",
    });

    if (!res.ok) {
      return {
        query: cleanQuery,
        dataSource: "local_catalog_fallback",
        candidates: [],
        error: `Wellknown returned HTTP ${res.status}`,
      };
    }

    const body = asRecord(await res.json());
    const rawResults = Array.isArray(body?.results) ? body.results : [];
    const candidates = rawResults
      .map(normalizeCandidate)
      .filter((item): item is WellknownSearchCandidate => item !== null);

    return {
      query: cleanQuery,
      dataSource: "wellknown_live",
      candidates,
    };
  } catch (error) {
    return {
      query: cleanQuery,
      dataSource: "local_catalog_fallback",
      candidates: [],
      error: error instanceof Error ? error.message : "Wellknown search failed",
    };
  }
}

/**
 * Resolves safer / live MCP server alternatives via Wellknown POST /api/v1/resolve.
 */
export async function resolveSaferAlternatives(
  need: string,
  limit = 3
): Promise<WellknownResolveResponse> {
  const cleanNeed = need.trim().slice(0, 200);
  if (!cleanNeed) {
    return { need: "", dataSource: "local_catalog_fallback", candidates: [] };
  }

  const { wellknownBaseUrl } = getEnv();
  const url = `${wellknownBaseUrl}/api/v1/resolve`;

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: buildHeaders(true),
      body: JSON.stringify({
        need: cleanNeed,
        protocols: ["mcp"],
        requireLive: true,
        limit: Math.min(8, Math.max(1, Math.floor(limit))),
      }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      cache: "no-store",
    });

    if (!res.ok) {
      return {
        need: cleanNeed,
        dataSource: "local_catalog_fallback",
        candidates: [],
        error: `Wellknown resolve returned HTTP ${res.status}`,
      };
    }

    const body = asRecord(await res.json());
    const rawCandidates = Array.isArray(body?.candidates) ? body.candidates : [];
    const candidates = rawCandidates
      .map(normalizeCandidate)
      .filter((item): item is WellknownSearchCandidate => item !== null);

    return {
      need: cleanNeed,
      dataSource: "wellknown_live",
      candidates,
    };
  } catch (error) {
    return {
      need: cleanNeed,
      dataSource: "local_catalog_fallback",
      candidates: [],
      error: error instanceof Error ? error.message : "Wellknown resolve failed",
    };
  }
}

/**
 * Fetches full declared/derived/observed agent facts via Wellknown GET /api/v1/agents/{handle}.
 */
export async function fetchWellknownAgentEnrichment(
  handle: string
): Promise<WellknownEnrichment | null> {
  const cleanHandle = handle.trim();
  if (!/^[a-zA-Z0-9._-]{1,100}$/.test(cleanHandle)) {
    return null;
  }

  const { wellknownBaseUrl } = getEnv();
  const url = `${wellknownBaseUrl}/api/v1/agents/${encodeURIComponent(cleanHandle)}`;

  try {
    const res = await fetch(url, {
      method: "GET",
      headers: buildHeaders(false),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      cache: "no-store",
    });
    if (!res.ok) return null;

    const body = asRecord(await res.json());
    if (!body) return null;

    const declared = asRecord(body.declared);
    const derived = asRecord(body.derived);
    const observed = asRecord(body.observed);
    const verification = asRecord(body.verification);

    const observedToolsRaw = Array.isArray(observed?.tools) ? observed.tools : [];
    const observedTools: string[] = [];
    for (const tool of observedToolsRaw) {
      if (typeof tool === "string" && tool.trim()) {
        observedTools.push(tool.trim());
      } else {
        const obj = asRecord(tool);
        const name = obj ? asString(obj.name) : "";
        if (name) observedTools.push(name);
      }
    }

    const declaredEndpoints = Array.isArray(declared?.endpoints) ? declared.endpoints : [];
    const firstEndpoint = asRecord(declaredEndpoints[0]);

    return {
      handle: asString(body.handle, cleanHandle),
      name: asString(declared?.name, cleanHandle),
      status: asString(observed?.status, "unknown"),
      claimVerified: verification?.claimed === true || verification?.verified === true,
      primaryEndpointUrl: firstEndpoint ? asString(firstEndpoint.url) || null : null,
      capabilities: extractCapabilitySlugs(derived?.capabilities),
      observedTools,
      dataSource: "wellknown_live",
    };
  } catch {
    return null;
  }
}

const MAX_ENRICHED_SERVERS = 6;

/**
 * Enriches up to 6 parsed servers with live Wellknown facts: a declared `wellknownHandle` is looked up
 * directly, otherwise the server name is searched and the top hit is fetched. Servers that cannot be
 * resolved are simply absent from the returned map (never fabricated).
 */
export async function enrichServersWithWellknown(
  servers: ParsedServerConfig[]
): Promise<Map<string, WellknownEnrichment>> {
  const targetServers = servers.slice(0, MAX_ENRICHED_SERVERS);
  const enrichments = await Promise.all(
    targetServers.map(async (server): Promise<[string, WellknownEnrichment | null]> => {
      if (server.wellknownHandle) {
        return [server.id, await fetchWellknownAgentEnrichment(server.wellknownHandle)];
      }

      const searchRes = await searchWellknownServers(server.name, 1);
      const topHandle = searchRes.candidates[0]?.handle;
      if (!topHandle) {
        return [server.id, null];
      }
      return [server.id, await fetchWellknownAgentEnrichment(topHandle)];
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
