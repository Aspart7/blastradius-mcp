import { describe, expect, it } from "vitest";
import { LiveRunRateLimiter, clientIdFromRequest } from "@/lib/security/rateLimit";

function makeLimiter(globalPerHour = 60) {
  let now = 1_000_000;
  const limiter = new LiveRunRateLimiter(
    { cooldownMs: 15_000, perClientPerHour: 8, globalPerHour },
    () => now
  );
  return {
    limiter,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

describe("Live Sandcovery run rate limiter", () => {
  it("enforces a 15 s cooldown per client with an accurate retryAfterSeconds", () => {
    const { limiter, advance } = makeLimiter();
    expect(limiter.tryConsume("1.2.3.4").allowed).toBe(true);

    advance(5_000);
    const refused = limiter.tryConsume("1.2.3.4");
    expect(refused).toMatchObject({ allowed: false, reason: "cooldown", retryAfterSeconds: 10 });

    // Other clients are unaffected by someone else's cooldown.
    expect(limiter.tryConsume("5.6.7.8").allowed).toBe(true);

    advance(10_000);
    expect(limiter.tryConsume("1.2.3.4").allowed).toBe(true);
  });

  it("caps each client at 8 live runs per rolling hour", () => {
    const { limiter, advance } = makeLimiter();
    for (let i = 0; i < 8; i++) {
      expect(limiter.tryConsume("9.9.9.9").allowed).toBe(true);
      advance(16_000);
    }
    const refused = limiter.tryConsume("9.9.9.9");
    expect(refused.allowed).toBe(false);
    if (!refused.allowed) {
      expect(refused.reason).toBe("client_hourly_limit");
      expect(refused.retryAfterSeconds).toBeGreaterThan(0);
      expect(refused.retryAfterSeconds).toBeLessThanOrEqual(3600);
    }

    advance(60 * 60 * 1000);
    expect(limiter.tryConsume("9.9.9.9").allowed).toBe(true);
  });

  it("enforces the global hourly ceiling across all clients", () => {
    const { limiter } = makeLimiter(3);
    expect(limiter.tryConsume("a").allowed).toBe(true);
    expect(limiter.tryConsume("b").allowed).toBe(true);
    expect(limiter.tryConsume("c").allowed).toBe(true);
    expect(limiter.tryConsume("d")).toMatchObject({ allowed: false, reason: "global_hourly_limit" });
  });

  it("refusals do not consume quota", () => {
    const { limiter, advance } = makeLimiter();
    limiter.tryConsume("x");
    for (let i = 0; i < 20; i++) limiter.tryConsume("x"); // spam during cooldown
    advance(15_000);
    expect(limiter.tryConsume("x").allowed).toBe(true);
  });

  it("derives the client id from proxy headers", () => {
    expect(clientIdFromRequest(new Request("http://x", { headers: { "x-forwarded-for": "203.0.113.7, 10.0.0.1" } }))).toBe(
      "203.0.113.7"
    );
    expect(clientIdFromRequest(new Request("http://x", { headers: { "x-real-ip": "198.51.100.2" } }))).toBe(
      "198.51.100.2"
    );
    expect(clientIdFromRequest(new Request("http://x"))).toBe("unknown");
  });
});
