export interface RuntimeEnv {
  wellknownApiKey: string | null;
  wellknownBaseUrl: string;
  sandcoveryApiKey: string | null;
  sandcoverySandboxSlug: string;
  sandcoveryTtlSeconds: number;
  geminiApiKey: string | null;
  geminiModel: string;
  publicAppUrl: string;
}

export interface AdapterCapabilityStatus {
  wellknown: {
    mode: "authenticated" | "anonymous";
    baseUrl: string;
    rateLimitPerMin: number;
  };
  sandcovery: {
    configured: boolean;
    executionMode: "sandcovery_live" | "deterministic_fallback";
    sandboxSlug: string;
    ttlSeconds: number;
  };
  gemini: {
    configured: boolean;
    narrativeMode: "gemini_live" | "deterministic_template";
    model: string;
  };
}

function cleanSecret(value: string | undefined): string | null {
  const trimmed = value?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : null;
}

function parseBoundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function parseAllowedWellknownUrl(raw: string | undefined): string {
  const fallback = "https://wellknown.network";
  if (!raw) return fallback;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:" || parsed.hostname !== "wellknown.network") {
      return fallback;
    }
    return parsed.origin;
  } catch {
    return fallback;
  }
}

function parseSafeModelName(raw: string | undefined, fallback: string): string {
  const cleaned = cleanSecret(raw);
  if (!cleaned || !/^[a-zA-Z0-9._-]{1,64}$/.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}

export function getEnv(): RuntimeEnv {
  return {
    wellknownApiKey: cleanSecret(process.env.WELLKNOWN_API_KEY),
    wellknownBaseUrl: parseAllowedWellknownUrl(process.env.WELLKNOWN_BASE_URL),
    sandcoveryApiKey: cleanSecret(process.env.SANDCOVERY_API_KEY),
    sandcoverySandboxSlug:
      cleanSecret(process.env.SANDCOVERY_SANDBOX_SLUG) ?? "sandcovery/2x4:cheapest",
    sandcoveryTtlSeconds: parseBoundedInt(process.env.SANDCOVERY_TTL_SECONDS, 120, 60, 180),
    geminiApiKey: cleanSecret(process.env.GEMINI_API_KEY),
    geminiModel: parseSafeModelName(process.env.GEMINI_MODEL, "gemini-2.5-flash"),
    publicAppUrl: cleanSecret(process.env.NEXT_PUBLIC_APP_URL) ?? "http://localhost:3000",
  };
}

/**
 * Returns safe, secret-free capability flags for UI banners and /api/health.
 */
export function getPublicCapabilities(): AdapterCapabilityStatus {
  const env = getEnv();
  return {
    wellknown: {
      mode: env.wellknownApiKey ? "authenticated" : "anonymous",
      baseUrl: env.wellknownBaseUrl,
      rateLimitPerMin: env.wellknownApiKey ? 120 : 30,
    },
    sandcovery: {
      configured: Boolean(env.sandcoveryApiKey),
      executionMode: env.sandcoveryApiKey ? "sandcovery_live" : "deterministic_fallback",
      sandboxSlug: env.sandcoverySandboxSlug,
      ttlSeconds: env.sandcoveryTtlSeconds,
    },
    gemini: {
      configured: Boolean(env.geminiApiKey),
      narrativeMode: env.geminiApiKey ? "gemini_live" : "deterministic_template",
      model: env.geminiModel,
    },
  };
}
