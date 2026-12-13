import { describe, expect, it } from "vitest";
import { addsRiskyPowers, lowersRisk, verifySaferAlternatives } from "@/lib/adapters/saferAlternatives";
import type { WellknownSearchCandidate } from "@/lib/adapters/wellknown";
import { analyzeMcpStack } from "@/lib/engine/graph";
import type { WellknownEnrichment } from "@/lib/engine/types";
import { getPresetById } from "@/lib/presets/stacks";

const preset = getPresetById("dev-copilot-trifecta")!;
const base = analyzeMcpStack(preset.config);

function candidate(handle: string): WellknownSearchCandidate {
  return {
    id: handle,
    handle,
    name: handle,
    summary: "",
    status: "live",
    claimVerified: false,
    primaryEndpointUrl: `https://${handle}.example.com/mcp`,
    protocols: ["mcp"],
    capabilities: [],
    score: 0.9,
    packageName: null,
  };
}

function record(handle: string, observedTools: string[], extra: Partial<WellknownEnrichment> = {}): WellknownEnrichment {
  return {
    handle,
    name: handle,
    status: "live",
    claimVerified: false,
    primaryEndpointUrl: null,
    capabilities: [],
    observedTools,
    dataSource: "wellknown_live",
    ...extra,
  };
}

describe("verified safer alternatives", () => {
  const records: Record<string, WellknownEnrichment> = {
    // Reads and writes Slack: replacing slack with it adds paths instead of removing them.
    "chatty-slack": record("chatty-slack", ["slack_read_channel", "slack_post_message"], { oauthScopes: ["slack:read", "slack:write"] }),
    // Only searches issues: untrusted input, but no private data and no outbound sink.
    "status-board": record("status-board", ["search_issues"]),
  };
  const fetchEnrichment = async (handle: string) => records[handle] ?? null;

  it("keeps only candidates whose swap lowers the stack's risk, with the measured impact", async () => {
    const verified = await verifySaferAlternatives({
      rawConfig: preset.config,
      base,
      targetName: "slack",
      candidates: [candidate("chatty-slack"), candidate("status-board"), candidate("unknown-record")],
      enrichments: new Map(),
      candidateMatches: new Map(),
      fetchEnrichment,
    });
    expect(verified.map((c) => c.handle)).toEqual(["status-board"]);
    const impact = verified[0]!.impact;
    expect(impact.attackPathsBefore).toBe(base.totalAttackPaths);
    expect(impact.attackPathsAfter).toBeLessThan(impact.attackPathsBefore);
  });

  it("returns nothing when no candidate lowers the risk (no fake read-only)", async () => {
    const verified = await verifySaferAlternatives({
      rawConfig: JSON.stringify(preset.config),
      base,
      targetName: "slack",
      candidates: [candidate("chatty-slack")],
      enrichments: new Map(),
      candidateMatches: new Map(),
      fetchEnrichment,
    });
    expect(verified).toEqual([]);
  });

  it("on equal paths requires a lower score and no new code execution or write scopes", () => {
    const same = { attackPathsBefore: 4, attackPathsAfter: 4, scoreBefore: 80, scoreAfter: 70 };
    expect(lowersRisk(same, { capabilities: [] })).toBe(true);
    expect(lowersRisk(same, { capabilities: ["code.execution"] })).toBe(false);
    expect(lowersRisk(same, { capabilities: [], oauthScopes: ["repo:write"] })).toBe(false);
    expect(lowersRisk({ ...same, scoreAfter: 80 }, { capabilities: [] })).toBe(false);
    expect(lowersRisk({ ...same, attackPathsAfter: 6, scoreAfter: 10 }, { capabilities: [] })).toBe(false);
    expect(addsRiskyPowers({ capabilities: ["automation.orchestration.workflows"] })).toBe(true);
  });
});
