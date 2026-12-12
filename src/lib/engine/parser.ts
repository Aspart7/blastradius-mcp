import type { ParsedServerConfig, RawStackInput, ServerTransport } from "@/lib/engine/types";

export const MAX_CONFIG_BYTES = 65_536;
export const MAX_SERVER_COUNT = 30;

export class StackParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StackParseError";
  }
}

export interface ParseStackResult {
  servers: ParsedServerConfig[];
  warnings: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function slugifyId(name: string, index: number): string {
  const normalized = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return normalized.length > 0 ? normalized : `server-${index + 1}`;
}

function isPlaceholderSecret(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (/^<.*>$/.test(trimmed)) return true;
  if (/^\$\{.*\}$/.test(trimmed)) return true;
  if (/^(your_|changeme|placeholder|example|dummy|test)/i.test(trimmed)) return true;
  return false;
}

function inferTransport(entry: Record<string, unknown>): ServerTransport {
  const declared =
    typeof entry.type === "string"
      ? entry.type.toLowerCase()
      : typeof entry.transport === "string"
        ? entry.transport.toLowerCase()
        : "";

  if (declared === "sse") return "sse";
  if (declared === "http" || declared === "streamable-http" || declared === "streamable_http") {
    return "http";
  }
  if (declared === "stdio") return "stdio";
  if (typeof entry.url === "string" && entry.url.trim().length > 0) return "http";
  if (typeof entry.command === "string" && entry.command.trim().length > 0) return "stdio";
  return "unknown";
}

function hasReadOnlyArg(args: string[]): boolean {
  return args.some((arg) => /^--?(read-?only|ro)$/i.test(arg.trim()));
}

function extractServerMap(parsed: unknown): Record<string, unknown> {
  if (!isPlainObject(parsed)) {
    throw new StackParseError(
      "MCP config must be a JSON object containing 'mcpServers' or 'servers'."
    );
  }

  if (isPlainObject(parsed.mcpServers)) {
    return parsed.mcpServers;
  }

  if (isPlainObject(parsed.servers)) {
    return parsed.servers;
  }

  if (Array.isArray(parsed.servers)) {
    const map: Record<string, unknown> = {};
    parsed.servers.forEach((item, idx) => {
      if (isPlainObject(item)) {
        const key =
          typeof item.name === "string" && item.name.trim().length > 0
            ? item.name.trim()
            : `server-${idx + 1}`;
        map[key] = item;
      }
    });
    return map;
  }

  throw new StackParseError(
    "Could not find 'mcpServers' (Claude Desktop / mcp.json) or 'servers' (VS Code / Cursor) in config."
  );
}

/**
 * Parses mcp.json / claude_desktop_config.json / VS Code MCP config safely.
 * Immediately strips all env values, retaining only env key names for risk classification.
 */
export function parseMcpStackConfig(rawInput: RawStackInput): ParseStackResult {
  let parsed: unknown;

  if (typeof rawInput === "string") {
    const byteLength = Buffer.byteLength(rawInput, "utf8");
    if (byteLength === 0 || rawInput.trim().length === 0) {
      throw new StackParseError("MCP config input is empty.");
    }
    if (byteLength > MAX_CONFIG_BYTES) {
      throw new StackParseError(
        `MCP config exceeds the ${MAX_CONFIG_BYTES} byte limit (${byteLength} bytes provided).`
      );
    }
    try {
      parsed = JSON.parse(rawInput);
    } catch (error) {
      const reason = error instanceof Error ? error.message : "Invalid JSON";
      throw new StackParseError(`Invalid JSON in MCP config: ${reason}`);
    }
  } else {
    const serializedBytes = Buffer.byteLength(JSON.stringify(rawInput), "utf8");
    if (serializedBytes > MAX_CONFIG_BYTES) {
      throw new StackParseError(`MCP config object exceeds the ${MAX_CONFIG_BYTES} byte limit.`);
    }
    parsed = rawInput;
  }

  const serverMap = extractServerMap(parsed);
  const entries = Object.entries(serverMap);

  if (entries.length === 0) {
    throw new StackParseError("MCP config contains 0 servers. Add at least one server to analyze.");
  }

  if (entries.length > MAX_SERVER_COUNT) {
    throw new StackParseError(
      `MCP config contains ${entries.length} servers, exceeding the safety limit of ${MAX_SERVER_COUNT}.`
    );
  }

  const warnings: string[] = [];
  const usedIds = new Set<string>();
  const servers: ParsedServerConfig[] = [];

  entries.forEach(([rawName, rawEntry], index) => {
    if (!isPlainObject(rawEntry)) {
      warnings.push(`Skipped server "${rawName}": entry must be an object.`);
      return;
    }

    const name = rawName.trim();
    if (!name) {
      warnings.push(`Skipped unnamed server at position ${index + 1}.`);
      return;
    }

    let id = slugifyId(name, index);
    while (usedIds.has(id)) {
      id = `${id}-${index + 1}`;
    }
    usedIds.add(id);

    const command =
      typeof rawEntry.command === "string" && rawEntry.command.trim().length > 0
        ? rawEntry.command.trim()
        : undefined;

    const args = Array.isArray(rawEntry.args)
      ? rawEntry.args.filter((item): item is string => typeof item === "string")
      : [];

    const url =
      typeof rawEntry.url === "string" && rawEntry.url.trim().length > 0
        ? rawEntry.url.trim()
        : undefined;

    const envKeys: string[] = [];
    let redactedRealValues = 0;
    if (isPlainObject(rawEntry.env)) {
      for (const [envKey, envVal] of Object.entries(rawEntry.env)) {
        const cleanKey = envKey.trim();
        if (!cleanKey) continue;
        envKeys.push(cleanKey);
        if (typeof envVal === "string" && !isPlaceholderSecret(envVal)) {
          redactedRealValues += 1;
        }
      }
    }

    if (redactedRealValues > 0) {
      warnings.push(
        `Redacted ${redactedRealValues} literal secret value(s) from "${name}". Only env key names are retained.`
      );
    }

    const declaredTools = Array.isArray(rawEntry.tools)
      ? rawEntry.tools
          .filter((t): t is string => typeof t === "string" && t.trim().length > 0)
          .map((t) => t.trim())
      : [];

    const wellknownHandle =
      typeof rawEntry.wellknownHandle === "string" && rawEntry.wellknownHandle.trim().length > 0
        ? rawEntry.wellknownHandle.trim()
        : undefined;

    const readOnlyHint = rawEntry.readOnly === true || hasReadOnlyArg(args);

    servers.push({
      id,
      name,
      transport: inferTransport(rawEntry),
      command,
      args,
      url,
      envKeys,
      wellknownHandle,
      declaredTools,
      readOnlyHint,
    });
  });

  if (servers.length === 0) {
    throw new StackParseError("No valid MCP server definitions were found in the config.");
  }

  return { servers, warnings };
}
