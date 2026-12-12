/**
 * Lightweight in-memory limiter that protects the Sandcovery API key from being burned by spam.
 * Per serverless instance: 15 s cooldown per client, 8 live runs per client per hour, and a global
 * ceiling of 60 live runs per hour. When a run is refused the caller degrades to an honest
 * deterministic_fallback instead of failing, so the demo always stays up.
 */

export const LIVE_RUN_COOLDOWN_MS = 15_000;
export const LIVE_RUNS_PER_CLIENT_PER_HOUR = 8;
export const LIVE_RUNS_GLOBAL_PER_HOUR = 60;
const WINDOW_MS = 60 * 60 * 1000;
const MAX_TRACKED_CLIENTS = 5_000;

export type LiveRunRefusalReason = "cooldown" | "client_hourly_limit" | "global_hourly_limit";

export type LiveRunDecision =
  | { allowed: true }
  | { allowed: false; reason: LiveRunRefusalReason; retryAfterSeconds: number; message: string };

export class LiveRunRateLimiter {
  private readonly clientRuns = new Map<string, number[]>();
  private globalRuns: number[] = [];

  constructor(
    private readonly limits = {
      cooldownMs: LIVE_RUN_COOLDOWN_MS,
      perClientPerHour: LIVE_RUNS_PER_CLIENT_PER_HOUR,
      globalPerHour: LIVE_RUNS_GLOBAL_PER_HOUR,
    },
    private readonly now: () => number = Date.now
  ) {}

  /** Checks the quota and, when allowed, records the run atomically. */
  tryConsume(clientId: string): LiveRunDecision {
    const now = this.now();
    const cutoff = now - WINDOW_MS;
    const key = clientId.trim().slice(0, 128) || "unknown";

    this.globalRuns = this.globalRuns.filter((t) => t > cutoff);
    const runs = (this.clientRuns.get(key) ?? []).filter((t) => t > cutoff);

    const last = runs[runs.length - 1];
    if (last !== undefined && now - last < this.limits.cooldownMs) {
      const retryAfterSeconds = Math.ceil((this.limits.cooldownMs - (now - last)) / 1000);
      this.clientRuns.set(key, runs);
      return {
        allowed: false,
        reason: "cooldown",
        retryAfterSeconds,
        message: `Live sandbox cooldown active (one live run per ${this.limits.cooldownMs / 1000}s per client); retry in ${retryAfterSeconds}s.`,
      };
    }

    if (runs.length >= this.limits.perClientPerHour) {
      const oldest = runs[0] ?? now;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + WINDOW_MS - now) / 1000));
      this.clientRuns.set(key, runs);
      return {
        allowed: false,
        reason: "client_hourly_limit",
        retryAfterSeconds,
        message: `Live sandbox limit reached (${this.limits.perClientPerHour} runs/hour per client); retry in ${retryAfterSeconds}s.`,
      };
    }

    if (this.globalRuns.length >= this.limits.globalPerHour) {
      const oldest = this.globalRuns[0] ?? now;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + WINDOW_MS - now) / 1000));
      return {
        allowed: false,
        reason: "global_hourly_limit",
        retryAfterSeconds,
        message: `Global live sandbox budget reached (${this.limits.globalPerHour} runs/hour); retry in ${retryAfterSeconds}s.`,
      };
    }

    runs.push(now);
    this.clientRuns.set(key, runs);
    this.globalRuns.push(now);
    this.prune(cutoff);
    return { allowed: true };
  }

  reset(): void {
    this.clientRuns.clear();
    this.globalRuns = [];
  }

  private prune(cutoff: number): void {
    if (this.clientRuns.size <= MAX_TRACKED_CLIENTS) return;
    for (const [key, runs] of this.clientRuns) {
      if (runs.every((t) => t <= cutoff)) this.clientRuns.delete(key);
    }
    // Still too many active clients: drop the oldest-inserted ones (Map preserves insertion order).
    while (this.clientRuns.size > MAX_TRACKED_CLIENTS) {
      const oldestKey = this.clientRuns.keys().next().value;
      if (oldestKey === undefined) break;
      this.clientRuns.delete(oldestKey);
    }
  }
}

const sharedLimiter = new LiveRunRateLimiter();

export function tryConsumeLiveSandboxRun(clientId: string): LiveRunDecision {
  return sharedLimiter.tryConsume(clientId);
}

export function resetLiveSandboxRateLimiter(): void {
  sharedLimiter.reset();
}

/**
 * Best-effort client identifier from proxy headers (Vercel sets x-forwarded-for / x-real-ip).
 * Used only as an in-memory rate-limit key; never logged or returned.
 */
export function clientIdFromRequest(request: Request): string {
  const forwarded = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  const realIp = request.headers.get("x-real-ip")?.trim();
  return forwarded || realIp || "unknown";
}
