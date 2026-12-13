import { describe, expect, it } from "vitest";
import { evaluateWellknownMatch, type WellknownSearchCandidate } from "@/lib/adapters/wellknown";
import { buildClaudeCodePermissions } from "@/lib/engine/claudeCode";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig } from "@/lib/engine/parser";
import type { WellknownEnrichment } from "@/lib/engine/types";
import { getPresetById } from "@/lib/presets/stacks";
// The three records as BlastRadius enriched them from the live Wellknown API on Dec 13, 2026
// (POST /api/analyze on production, servers[].wellknown).
import liveRecords from "./fixtures/wellknown-live-cloud.json";

const PRESET_ID = "wellknown-live-cloud";
const records = liveRecords as Record<string, WellknownEnrichment>;

function liveEnrichments(): Map<string, WellknownEnrichment> {
  return new Map(Object.entries(records));
}

describe("Live Cloud Stack (Wellknown) preset", () => {
  const preset = getPresetById(PRESET_ID)!;

  it("is a plain remote mcp.json: endpoint URLs only, no declared tools or readOnly flags", () => {
    expect(preset).toBeDefined();
    const { servers } = parseMcpStackConfig(preset.config);
    expect(servers.map((s) => s.id).sort()).toEqual(Object.keys(records).sort());
    for (const server of servers) {
      expect(server.transport).toBe("http");
      expect(server.url).toMatch(/^https:\/\//);
      expect(server.declaredTools).toEqual([]);
      expect(server.readOnlyHint).toBe(false);
    }
  });

  it("matches every server to its live registry record by endpoint identity, never by name", () => {
    const { servers } = parseMcpStackConfig(preset.config);
    for (const server of servers) {
      const record = records[server.id]!;
      const candidate: WellknownSearchCandidate = {
        id: `ag_${record.handle}`,
        handle: record.handle,
        name: record.name,
        summary: "",
        status: record.status,
        claimVerified: record.claimVerified,
        primaryEndpointUrl: record.primaryEndpointUrl,
        protocols: ["mcp"],
        capabilities: record.capabilities,
        score: 0.6,
        packageName: null,
      };
      expect(evaluateWellknownMatch(server, candidate)).toMatchObject({ strong: true, matchedBy: "endpoint_identity" });
      // The same record served from another endpoint is only a weak, informational match.
      expect(
        evaluateWellknownMatch(server, { ...candidate, primaryEndpointUrl: "https://other.example.com/mcp" }).strong
      ).toBe(false);
    }
  });

  it("finds the cross-server trifecta from observed facts and cuts it with one gate on the sink", () => {
    const analysis = analyzeMcpStack(preset.config, { stackId: PRESET_ID, wellknownByServerId: liveEnrichments() });
    const roles = Object.fromEntries(analysis.servers.map((s) => [s.id, [...s.roles].sort()]));
    expect(roles).toEqual({
      "you-com-web-access-ai": ["private_data", "untrusted_input"],
      "pipeworx-mcp-notion-connect": ["private_data"],
      "ray-notifications": ["exfiltration_sink"],
    });
    // Roles rest on what Wellknown observed, not on inference from the endpoint alone.
    for (const server of analysis.servers) {
      expect(server.wellknown?.matchedBy).toBe("endpoint_identity");
      expect(server.evidence.some((e) => e.signalSource === "wellknown_observed_tool" || e.signalSource === "wellknown_oauth_scope")).toBe(true);
    }

    expect(analysis.totalAttackPaths).toBe(2);
    expect(analysis.attackPaths.every((p) => p.kind === "cross_server_trifecta")).toBe(true);
    expect(analysis.attackPaths.every((p) => p.sinkServerId === "ray-notifications")).toBe(true);
    expect(analysis.attackPaths.some((p) => p.privateServerId === "pipeworx-mcp-notion-connect")).toBe(true);
    expect(analysis.minCut.checkpoints.map((c) => c.serverId)).toEqual(["ray-notifications"]);
    expect(analysis.minCut.coveragePct).toBe(100);
    expect(analysis.minCut.pathsBlocked).toBe(analysis.minCut.totalPaths);
  });

  it("exports a Claude Code ask rule for the Ray sink only, gating the whole server (never under-gates)", () => {
    const analysis = analyzeMcpStack(preset.config, { stackId: PRESET_ID, wellknownByServerId: liveEnrichments() });
    const exported = buildClaudeCodePermissions(analysis);
    expect(exported.coverage.pathsCovered).toBe(analysis.totalAttackPaths);
    // Part of Ray's sink role comes from registry capabilities (email, chat, notifications), not from one
    // specific tool, so the export gates every Ray tool rather than guessing which ones send data out.
    expect(exported.settings.permissions.ask).toEqual(["mcp__ray-notifications__*"]);
  });

  it("still cuts every path when Wellknown is unreachable (endpoint inference only)", () => {
    const analysis = analyzeMcpStack(preset.config, { stackId: PRESET_ID });
    expect(analysis.minCut.coveragePct).toBe(100);
    expect(analysis.minCut.pathsBlocked).toBe(analysis.minCut.totalPaths);
  });
});
