import { describe, expect, it } from "vitest";
import type { TaintRole, WellknownEnrichment } from "@/lib/engine/types";
import { classifyRegistryRecord, computeRoleView, mulberry32, summarizeRegistryScan } from "@/lib/registry/insights";

const U: TaintRole = "untrusted_input";
const P: TaintRole = "private_data";
const S: TaintRole = "exfiltration_sink";

function enrichment(overrides: Partial<WellknownEnrichment>): WellknownEnrichment {
  return {
    handle: "x",
    name: "X",
    status: "live",
    claimVerified: false,
    primaryEndpointUrl: "https://x.example.com/mcp",
    capabilities: [],
    observedTools: [],
    dataSource: "wellknown_live",
    ...overrides,
  };
}

describe("registry insights", () => {
  it("counts lethal pairs, separating risk that exists only in composition", () => {
    // [U], [P], [S], [U,P,S]: pairs completing the trifecta are those including the full server (3)
    // plus none of the singles (U+P, U+S, P+S each miss a role) => 3 of 6 lethal, 0 composition-only.
    const view = computeRoleView([{ roles: [U] }, { roles: [P] }, { roles: [S] }, { roles: [U, P, S] }]);
    expect(view.lethalPairs).toBeCloseTo(3 / 6);
    expect(view.compositionOnlyPairs).toBe(0);
    expect(view.singleServerTrifecta).toBeCloseTo(1 / 4);

    // [U,P] + [S] completes it although neither is lethal alone.
    const composed = computeRoleView([{ roles: [U, P] }, { roles: [S] }, { roles: [] }, { roles: [U] }]);
    expect(composed.compositionOnlyPairs).toBeCloseTo(1 / 6);
    expect(composed.singleServerTrifecta).toBe(0);
    expect(composed.anyRole).toBeCloseTo(3 / 4);
    expect(composed.lethalFourServerStacks).toBe(1); // the only 4-stack is all four servers
  });

  it("is deterministic for a given seed", () => {
    const entries = Array.from({ length: 12 }, (_, i) => ({ roles: i % 3 === 0 ? [U] : i % 3 === 1 ? [P] : [S] }));
    expect(computeRoleView(entries, 7).lethalFourServerStacks).toBe(computeRoleView(entries, 7).lethalFourServerStacks);
    const a = mulberry32(1);
    const b = mulberry32(1);
    expect([a(), a(), a()]).toEqual([b(), b(), b()]);
  });

  it("keeps the observed-only view free of name and capability inference", () => {
    const entry = classifyRegistryRecord(
      enrichment({
        handle: "slack-relay",
        capabilities: ["communication.chat"],
        oauthScopes: ["chat:write"],
        observedSurface: {
          toolCount: 1,
          tools: [{ name: "list_items", readOnlyHint: true }],
          hiddenText: { level: "none", total: 0, kinds: [] },
          serverVersion: null,
          lastSeenAt: null,
        },
        observedTools: ["list_items"],
      })
    );
    expect(entry.roles).toContain(U); // from the "slack" name heuristic
    expect(entry.observedRoles).toEqual([S]); // only the observed write scope
    expect(entry.toolsObservable).toBe(true);
    expect(entry.readOnlyAnnotatedTools).toBe(1);
  });

  it("keeps the fail-safe remote-endpoint default out of the evidence view", () => {
    // No name, capability or observed signal: the product gates it (untrusted + sink), the stats don't count it.
    const silent = classifyRegistryRecord(enrichment({ handle: "zq-7" }));
    expect(silent.roles).toEqual([S, U].sort());
    expect(silent.evidenceRoles).toEqual([]);
    expect(silent.observedRoles).toEqual([]);

    const summary = summarizeRegistryScan([silent, silent], { query: "q", populationSize: 2, sampling: "t" }, "x");
    expect(summary.conservative.anyRole).toBe(1);
    expect(summary.evidence.anyRole).toBe(0);
  });

  it("summarizes surface facts and documents its caveats", () => {
    const entries = [
      classifyRegistryRecord(enrichment({ handle: "a", oauthScopes: ["repo"] })),
      classifyRegistryRecord(
        enrichment({
          handle: "b",
          observedTools: ["send_email"],
          observedSurface: {
            toolCount: 1,
            tools: [{ name: "send_email", destructiveHint: true }],
            hiddenText: { level: "high", total: 1, kinds: ["zero_width"] },
            serverVersion: null,
            lastSeenAt: null,
          },
        })
      ),
    ];
    const summary = summarizeRegistryScan(entries, { query: "q", populationSize: 10, sampling: "test" }, "2026-12-12T00:00:00Z");
    expect(summary.source.sampleSize).toBe(2);
    expect(summary.surface.serversWithWriteScope).toBeCloseTo(0.5);
    expect(summary.surface.serversWithHiddenText).toBeCloseTo(0.5);
    expect(summary.surface.serversWithDestructiveTool).toBeCloseTo(0.5);
    expect(summary.examples.hiddenText).toEqual(["b"]);
    expect(summary.caveats.length).toBeGreaterThanOrEqual(3);
  });
});
