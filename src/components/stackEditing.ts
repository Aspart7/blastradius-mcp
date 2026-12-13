/**
 * Pure helpers that edit the user's mcp.json text in the Workbench editor.
 * They never touch secrets: entries added here carry only a Wellknown handle and a public endpoint
 * URL. They never claim `readOnly`: a server is only as safe as its observed tools and scopes show.
 */

export interface StackServerEntry {
  wellknownHandle?: string;
  url?: string;
  type?: string;
}

export interface WellknownServerRef {
  handle: string;
  primaryEndpointUrl: string | null;
}

export type StackEditResult = { ok: true; text: string; key: string } | { ok: false; error: string };

type JsonObject = Record<string, unknown>;

function isPlainObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseConfig(text: string): { ok: true; config: JsonObject } | { ok: false; error: string } {
  const trimmed = text.trim();
  if (!trimmed) {
    return { ok: true, config: { mcpServers: {} } };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!isPlainObject(parsed)) {
      return { ok: false, error: "mcp.json must be a JSON object." };
    }
    return { ok: true, config: parsed };
  } catch (error) {
    const reason = error instanceof Error ? error.message : "Invalid JSON";
    return { ok: false, error: `Fix the mcp.json syntax first: ${reason}` };
  }
}

/** Returns the key that holds the server map: `mcpServers` (Claude) or `servers` (VS Code / Cursor). */
function serverMapKey(config: JsonObject): "mcpServers" | "servers" {
  if (isPlainObject(config.mcpServers)) return "mcpServers";
  if (isPlainObject(config.servers)) return "servers";
  return "mcpServers";
}

export function uniqueServerKey(existing: Iterable<string>, base: string): string {
  const taken = new Set(existing);
  const cleanBase = base.trim() || "wellknown-server";
  if (!taken.has(cleanBase)) return cleanBase;
  let suffix = 2;
  while (taken.has(`${cleanBase}-${suffix}`)) suffix += 1;
  return `${cleanBase}-${suffix}`;
}

export function buildWellknownEntry(ref: WellknownServerRef): StackServerEntry {
  const entry: StackServerEntry = { wellknownHandle: ref.handle };
  if (ref.primaryEndpointUrl) {
    entry.url = ref.primaryEndpointUrl;
    entry.type = "http";
  }
  return entry;
}

function serialize(config: JsonObject): string {
  return JSON.stringify(config, null, 2);
}

/** Appends a Wellknown-registered server to the stack under a unique key (its handle). */
export function addWellknownServer(text: string, ref: WellknownServerRef): StackEditResult {
  const parsed = parseConfig(text);
  if (!parsed.ok) return parsed;

  const config = parsed.config;
  const mapKey = serverMapKey(config);
  const servers: JsonObject = isPlainObject(config[mapKey]) ? { ...(config[mapKey] as JsonObject) } : {};
  const key = uniqueServerKey(Object.keys(servers), ref.handle);
  servers[key] = buildWellknownEntry(ref);

  return { ok: true, text: serialize({ ...config, [mapKey]: servers }), key };
}

/**
 * Replaces the risky server `targetName` with a Wellknown alternative, keeping the position of the
 * entry in the server map so the editor diff stays readable. The re-analysis then classifies the
 * alternative from its own Wellknown record, with no read-only claim added here.
 */
export function swapServerWithAlternative(
  text: string,
  targetName: string,
  ref: WellknownServerRef
): StackEditResult {
  const parsed = parseConfig(text);
  if (!parsed.ok) return parsed;

  const config = parsed.config;
  const mapKey = serverMapKey(config);
  const current = config[mapKey];
  if (!isPlainObject(current)) {
    return { ok: false, error: "No server map found in mcp.json." };
  }

  const targetKey = Object.keys(current).find((k) => k.trim() === targetName.trim());
  if (targetKey === undefined) {
    return { ok: false, error: `Server "${targetName}" is no longer in the editor.` };
  }

  const otherKeys = Object.keys(current).filter((k) => k !== targetKey);
  const newKey = uniqueServerKey(otherKeys, ref.handle);
  const next: JsonObject = {};
  for (const [key, value] of Object.entries(current)) {
    if (key === targetKey) {
      next[newKey] = buildWellknownEntry(ref);
    } else {
      next[key] = value;
    }
  }

  return { ok: true, text: serialize({ ...config, [mapKey]: next }), key: newKey };
}

export function prettyConfig(config: unknown): string {
  return JSON.stringify(config, null, 2);
}
