import { TtlCache } from "@/lib/cache/ttlCache";
import { getEnv } from "@/lib/config/env";
import type {
  ParsedServerConfig,
  WellknownCandidateMatch,
  WellknownEnrichment,
  WellknownObservedSurface,
  WellknownObservedTool,
} from "@/lib/engine/types";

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
  /** npm package the record ships (`packageFacts.name`), used to prove identity. */
  packageName: string | null;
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

/** Successful live registry responses are cached for 7 minutes (max 200 entries per instance). */
export const WELLKNOWN_CACHE_TTL_MS = 7 * 60 * 1000;
export const WELLKNOWN_CACHE_MAX_ENTRIES = 200;

type CachedValue = WellknownSearchResponse | WellknownResolveResponse | WellknownEnrichment;
const wellknownCache = new TtlCache<CachedValue>(WELLKNOWN_CACHE_TTL_MS, WELLKNOWN_CACHE_MAX_ENTRIES);

/** Test/ops hook: drops every cached Wellknown response. */
export function clearWellknownCache(): void {
  wellknownCache.clear();
}

export function getWellknownCacheSize(): number {
  return wellknownCache.size;
}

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
    packageName: asString(asRecord(obj.packageFacts)?.name) || null,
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
  const cacheKey = `search:${cleanQuery.toLowerCase()}:${boundedLimit}`;
  const cached = wellknownCache.get(cacheKey) as WellknownSearchResponse | undefined;
  if (cached) return cached;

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

    const live: WellknownSearchResponse = {
      query: cleanQuery,
      dataSource: "wellknown_live",
      candidates,
    };
    wellknownCache.set(cacheKey, live);
    return live;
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
  const boundedLimit = Math.min(8, Math.max(1, Math.floor(limit)));
  const cacheKey = `resolve:${cleanNeed.toLowerCase()}:${boundedLimit}`;
  const cached = wellknownCache.get(cacheKey) as WellknownResolveResponse | undefined;
  if (cached) return cached;

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: buildHeaders(true),
      body: JSON.stringify({
        need: cleanNeed,
        protocols: ["mcp"],
        requireLive: true,
        limit: boundedLimit,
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

    const live: WellknownResolveResponse = {
      need: cleanNeed,
      dataSource: "wellknown_live",
      candidates,
    };
    wellknownCache.set(cacheKey, live);
    return live;
  } catch (error) {
    return {
      need: cleanNeed,
      dataSource: "local_catalog_fallback",
      candidates: [],
      error: error instanceof Error ? error.message : "Wellknown resolve failed",
    };
  }
}

function extractToolNames(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const names: string[] = [];
  for (const tool of raw) {
    if (typeof tool === "string" && tool.trim()) {
      names.push(tool.trim());
    } else {
      const obj = asRecord(tool);
      const name = obj ? asString(obj.name) : "";
      if (name) names.push(name);
    }
  }
  return names;
}

const optionalBool = (value: unknown): boolean | undefined => (typeof value === "boolean" ? value : undefined);

/** Parses `GET /api/v1/agents/{handle}/tools` (observed tools/list + hidden-text scan). */
export function parseObservedSurface(raw: unknown): WellknownObservedSurface | null {
  const current = asRecord(asRecord(raw)?.current);
  if (!current) return null;
  const tools: WellknownObservedTool[] = [];
  for (const item of Array.isArray(current.tools) ? current.tools : []) {
    const tool = asRecord(item);
    const name = tool ? asString(tool.name).trim() : "";
    if (!tool || !name) continue;
    const annotations = asRecord(tool.annotations);
    tools.push({
      name: name.slice(0, 120),
      readOnlyHint: optionalBool(annotations?.readOnlyHint),
      destructiveHint: optionalBool(annotations?.destructiveHint),
      openWorldHint: optionalBool(annotations?.openWorldHint),
    });
    if (tools.length >= 200) break;
  }
  const hidden = asRecord(current.hiddenText);
  return {
    toolCount: typeof current.toolCount === "number" ? current.toolCount : tools.length,
    tools,
    hiddenText: {
      level: asString(hidden?.level, "unknown"),
      total: typeof hidden?.total === "number" ? hidden.total : 0,
      kinds: Array.isArray(hidden?.kinds) ? hidden.kinds.filter((k): k is string => typeof k === "string") : [],
    },
    serverVersion: asString(current.serverVersion) || null,
    lastSeenAt: asString(current.lastSeenAt) || null,
  };
}

/** OAuth scopes advertised by the live endpoint (RFC 9728 metadata, else the WWW-Authenticate scope). */
export function extractObservedOauthScopes(observed: Record<string, unknown> | null): string[] {
  const scopes = new Set<string>();
  for (const fact of Array.isArray(observed?.endpointFacts) ? observed.endpointFacts : []) {
    const supported = asRecord(asRecord(asRecord(fact)?.auth)?.resourceMetadata)?.scopesSupported;
    if (Array.isArray(supported)) {
      supported.forEach((s) => typeof s === "string" && s.trim() && scopes.add(s.trim()));
    }
  }
  if (scopes.size === 0) {
    for (const obs of Array.isArray(observed?.latestObservations) ? observed.latestObservations : []) {
      const header = asString(asRecord(asRecord(obs)?.detail)?.wwwAuthenticate);
      const match = /scope="([^"]*)"/.exec(header);
      if (match?.[1]) {
        match[1].split(/\s+/).forEach((s) => s && scopes.add(s));
        break;
      }
    }
  }
  return [...scopes].slice(0, 40);
}

async function fetchWellknownJson(url: string): Promise<Record<string, unknown> | null> {
  const res = await fetch(url, {
    method: "GET",
    headers: buildHeaders(false),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    cache: "no-store",
  });
  return res.ok ? asRecord(await res.json()) : null;
}

/**
 * Fetches full declared/derived/observed agent facts via Wellknown GET /api/v1/agents/{handle},
 * plus the observed tool surface from GET /api/v1/agents/{handle}/tools (best effort).
 */
export async function fetchWellknownAgentEnrichment(
  handle: string
): Promise<WellknownEnrichment | null> {
  const cleanHandle = handle.trim();
  if (!/^[a-zA-Z0-9._-]{1,100}$/.test(cleanHandle)) {
    return null;
  }

  const { wellknownBaseUrl } = getEnv();
  const base = `${wellknownBaseUrl}/api/v1/agents/${encodeURIComponent(cleanHandle)}`;
  const cacheKey = `agent:${cleanHandle.toLowerCase()}`;
  const cached = wellknownCache.get(cacheKey) as WellknownEnrichment | undefined;
  if (cached) return cached;

  try {
    const [body, toolsBody] = await Promise.all([
      fetchWellknownJson(base),
      fetchWellknownJson(`${base}/tools`).catch(() => null),
    ]);
    if (!body) return null;

    const declared = asRecord(body.declared);
    const derived = asRecord(body.derived);
    const observed = asRecord(body.observed);
    const verification = asRecord(body.verification);
    const reliability = asRecord(observed?.reliability30d);

    const declaredEndpoints = Array.isArray(declared?.endpoints) ? declared.endpoints : [];
    const firstEndpoint = asRecord(declaredEndpoints[0]);
    const observedSurface = parseObservedSurface(toolsBody);
    const recordObservedTools = extractToolNames(observed?.tools);

    const enrichment: WellknownEnrichment = {
      handle: asString(body.handle, cleanHandle),
      name: asString(declared?.name, cleanHandle),
      status: asString(observed?.status, "unknown"),
      claimVerified: verification?.claimed === true || verification?.verified === true,
      primaryEndpointUrl: firstEndpoint ? asString(firstEndpoint.url) || null : null,
      capabilities: extractCapabilitySlugs(derived?.capabilities),
      observedTools:
        recordObservedTools.length > 0 ? recordObservedTools : (observedSurface?.tools.map((t) => t.name) ?? []),
      declaredTools: extractToolNames(declared?.tools),
      observedSurface,
      oauthScopes: extractObservedOauthScopes(observed),
      observationBasis: asString(reliability?.basis) || null,
      observationNote: asString(asRecord(reliability?.measures)?.tools) || null,
      dataSource: "wellknown_live",
    };
    wellknownCache.set(cacheKey, enrichment);
    return enrichment;
  } catch {
    return null;
  }
}

/* ---------------------------------------------------------------------------------------------- */
/* Strict matching: a registry record only contributes taint roles when it is provably the same    */
/* server. A similar name or a high relevance score is not proof: live data showed a third-party   */
/* "Slack MCP" (different package) adding private_data to the official Slack server. So a search   */
/* hit must share the server's identity: its npm package or its remote endpoint.                   */
/* ---------------------------------------------------------------------------------------------- */

/** Score at or above which a non-identical hit is reported as a "close" candidate in the UI. */
export const STRONG_MATCH_MIN_SCORE = 0.88;

const NPM_PACKAGE_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
const LAUNCHER_COMMANDS = new Set([
  "npx", "npm", "node", "pnpm", "pnpx", "bunx", "bun", "deno", "uvx", "uv", "pipx",
  "python", "python3", "cmd", "cmd.exe", "docker", "run", "exec", "dlx",
]);

/** Strips a trailing version/tag: `@scope/pkg@1.2.3` -> `@scope/pkg`, `pkg@latest` -> `pkg`. */
function stripPackageVersion(spec: string): string {
  const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
  return (at > 0 ? spec.slice(0, at) : spec).toLowerCase();
}

/** Package names a launch command runs, e.g. `npx -y @modelcontextprotocol/server-slack`. */
export function launchPackageNames(server: Pick<ParsedServerConfig, "command" | "args">): string[] {
  const names = new Set<string>();
  for (const raw of [server.command ?? "", ...server.args]) {
    const arg = raw.trim();
    if (!arg || arg.startsWith("-") || arg.includes("\\") || arg.includes(":")) continue;
    const name = stripPackageVersion(arg);
    if (NPM_PACKAGE_RE.test(name) && !LAUNCHER_COMMANDS.has(name)) names.add(name);
  }
  return Array.from(names);
}

function normalizeEndpoint(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return `${parsed.protocol}//${parsed.host.toLowerCase()}${parsed.pathname.replace(/\/+$/, "")}`;
  } catch {
    return null;
  }
}

/** The npm package a registry record ships, from `packageFacts.name` or an `npm:<pkg>` endpoint. */
function candidatePackageNames(candidate: WellknownSearchCandidate): string[] {
  const names = new Set<string>();
  if (candidate.packageName) names.add(stripPackageVersion(candidate.packageName));
  const endpoint = candidate.primaryEndpointUrl ?? "";
  if (endpoint.startsWith("npm:")) names.add(stripPackageVersion(endpoint.slice(4)));
  return Array.from(names);
}

const GENERIC_NAME_TOKENS = new Set([
  "mcp",
  "server",
  "servers",
  "modelcontextprotocol",
  "model",
  "context",
  "protocol",
  "official",
  "the",
  "npx",
  "y",
]);

export function significantNameTokens(value: string): string[] {
  return Array.from(
    new Set(
      value
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((token) => token.length > 0 && !GENERIC_NAME_TOKENS.has(token))
    )
  ).sort();
}

function sameTokenSet(a: string[], b: string[]): boolean {
  return a.length > 0 && a.length === b.length && a.every((token, idx) => token === b[idx]);
}

export interface WellknownMatchVerdict {
  strong: boolean;
  matchedBy: "package_identity" | "endpoint_identity" | null;
  reason: string;
}

export type MatchableServer = Pick<ParsedServerConfig, "name" | "command" | "args" | "url">;

/**
 * A search hit is a strong match only if it is live, speaks MCP, and is provably the same server:
 * it ships the npm package this server launches, or it serves the exact remote endpoint configured
 * in mcp.json. Name similarity and relevance score are reported, but never sufficient on their own.
 */
export function evaluateWellknownMatch(
  server: MatchableServer,
  candidate: WellknownSearchCandidate
): WellknownMatchVerdict {
  if (candidate.status !== "live") {
    return { strong: false, matchedBy: null, reason: `status is "${candidate.status}", not "live"` };
  }
  if (!candidate.protocols.map((p) => p.toLowerCase()).includes("mcp")) {
    return { strong: false, matchedBy: null, reason: "record does not declare the mcp protocol" };
  }

  const launched = launchPackageNames(server);
  const shipped = candidatePackageNames(candidate);
  const sharedPackage = shipped.find((pkg) => launched.includes(pkg));
  if (sharedPackage) {
    return { strong: true, matchedBy: "package_identity", reason: `ships the launched package ${sharedPackage}` };
  }

  const serverEndpoint = server.url ? normalizeEndpoint(server.url) : null;
  const candidateEndpoint = candidate.primaryEndpointUrl ? normalizeEndpoint(candidate.primaryEndpointUrl) : null;
  if (serverEndpoint && candidateEndpoint && serverEndpoint === candidateEndpoint) {
    return { strong: true, matchedBy: "endpoint_identity", reason: `serves the configured endpoint ${serverEndpoint}` };
  }

  const serverTokens = significantNameTokens(server.name);
  const sameName =
    sameTokenSet(serverTokens, significantNameTokens(candidate.handle)) ||
    sameTokenSet(serverTokens, significantNameTokens(candidate.name));
  const identity = shipped.length > 0 ? `ships ${shipped.join(", ")}` : "no package or matching endpoint";
  const similarity = sameName
    ? "same name"
    : candidate.score >= STRONG_MATCH_MIN_SCORE
      ? `score ${candidate.score.toFixed(2)}`
      : `name differs, score ${candidate.score.toFixed(2)}`;
  return {
    strong: false,
    matchedBy: null,
    reason: `${similarity}, but a different server (${identity}; launches ${launched.join(", ") || "no package"})`,
  };
}

export interface WellknownEnrichmentResult {
  /** Strong matches: these records feed taint classification. */
  enrichments: Map<string, WellknownEnrichment>;
  /** Weak matches: informational only, never used for taint roles. */
  candidateMatches: Map<string, WellknownCandidateMatch>;
}

const MAX_ENRICHED_SERVERS = 6;
const SEARCH_CANDIDATES_PER_SERVER = 3;

/**
 * Enriches up to 6 parsed servers with live Wellknown facts. An explicit `wellknownHandle` is trusted
 * directly; otherwise the server name is searched and the first strict match (see
 * `evaluateWellknownMatch`) is fetched. Weak hits are kept as `candidateMatches` for transparency.
 * Servers that cannot be resolved are simply absent (never fabricated).
 */
export async function enrichServersWithWellknown(
  servers: ParsedServerConfig[]
): Promise<WellknownEnrichmentResult> {
  const targetServers = servers.slice(0, MAX_ENRICHED_SERVERS);
  const results = await Promise.all(
    targetServers.map(
      async (
        server
      ): Promise<{ id: string; enrichment: WellknownEnrichment | null; candidate: WellknownCandidateMatch | null }> => {
        if (server.wellknownHandle) {
          const enrichment = await fetchWellknownAgentEnrichment(server.wellknownHandle);
          return {
            id: server.id,
            enrichment: enrichment ? { ...enrichment, matchedBy: "explicit_handle" } : null,
            candidate: null,
          };
        }

        const searchRes = await searchWellknownServers(server.name, SEARCH_CANDIDATES_PER_SERVER);
        if (searchRes.dataSource !== "wellknown_live" || searchRes.candidates.length === 0) {
          return { id: server.id, enrichment: null, candidate: null };
        }

        for (const candidate of searchRes.candidates) {
          const verdict = evaluateWellknownMatch(server, candidate);
          if (verdict.strong && verdict.matchedBy) {
            const enrichment = await fetchWellknownAgentEnrichment(candidate.handle);
            if (enrichment) {
              return { id: server.id, enrichment: { ...enrichment, matchedBy: verdict.matchedBy }, candidate: null };
            }
          }
        }

        const top = searchRes.candidates[0];
        if (!top) return { id: server.id, enrichment: null, candidate: null };
        const verdict = evaluateWellknownMatch(server, top);
        return {
          id: server.id,
          enrichment: null,
          candidate: {
            handle: top.handle,
            name: top.name,
            status: top.status,
            score: top.score,
            protocols: top.protocols,
            reason: verdict.reason,
            dataSource: "wellknown_live",
          },
        };
      }
    )
  );

  const enrichments = new Map<string, WellknownEnrichment>();
  const candidateMatches = new Map<string, WellknownCandidateMatch>();
  for (const { id, enrichment, candidate } of results) {
    if (enrichment) enrichments.set(id, enrichment);
    else if (candidate) candidateMatches.set(id, candidate);
  }
  return { enrichments, candidateMatches };
}

