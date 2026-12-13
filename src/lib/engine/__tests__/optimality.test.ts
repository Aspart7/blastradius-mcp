import { describe, expect, it } from "vitest";
import {
  analyzeMcpStack,
  computeOptimalityCertificate,
  findDisjointChainPacking,
} from "@/lib/engine/graph";
import type { AttackPath, BlastRadiusAnalysis } from "@/lib/engine/types";
import { getPresetById, PRESET_STACKS } from "@/lib/presets/stacks";

function analyzePreset(id: string): BlastRadiusAnalysis {
  const preset = getPresetById(id);
  if (!preset) throw new Error(`missing preset ${id}`);
  return analyzeMcpStack(preset.config, { stackId: preset.id });
}

function expectDisjoint(witnesses: Array<{ serverIds: string[] }>) {
  const seen = new Set<string>();
  for (const witness of witnesses) {
    for (const id of witness.serverIds) {
      expect(seen.has(id), `server ${id} appears in two witness chains`).toBe(false);
      seen.add(id);
    }
  }
}

function chain(id: string, servers: [string, string, string]): AttackPath {
  return {
    id,
    sourceServerId: servers[0],
    privateServerId: servers[1],
    sinkServerId: servers[2],
    involvedServerIds: [...new Set(servers)],
    kind: new Set(servers).size === 1 ? "single_server_trifecta" : "cross_server_trifecta",
    severityScore: 80,
    severity: "critical",
    title: id,
    attackScenario: id,
  } as AttackPath;
}

describe("Min-Cut optimality certificate (server-disjoint packing, ν = τ)", () => {
  it("proves the Engineering Copilot cut with exactly 2 server-disjoint chains", () => {
    const analysis = analyzePreset("dev-copilot-trifecta");
    const cert = analysis.minCut.certificate;
    expect(analysis.minCut.checkpoints).toHaveLength(2);
    expect(cert?.method).toBe("disjoint_packing");
    expect(cert?.proven).toBe(true);
    expect(cert?.gates).toBe(2);
    expect(cert?.lowerBound).toBe(2);
    expect(cert?.witnessPaths).toHaveLength(2);
    expectDisjoint(cert?.witnessPaths ?? []);

    // Each witness is a real reported lethal chain, and its server set matches that chain.
    const byId = new Map(analysis.attackPaths.map((p) => [p.id, p]));
    for (const witness of cert?.witnessPaths ?? []) {
      const path = byId.get(witness.pathId);
      expect(path).toBeDefined();
      expect([...new Set(path?.involvedServerIds)].sort()).toEqual(witness.serverIds);
    }
    const sets = (cert?.witnessPaths ?? []).map((w) => w.serverIds.join("+")).sort();
    // github alone is a full trifecta; fetch → filesystem → slack is the widest chain that avoids github.
    expect(sets).toEqual(["fetch+filesystem+slack", "github"]);
  });

  it("never claims more witnesses than gates, and witnesses are always disjoint, on every preset", () => {
    for (const preset of PRESET_STACKS) {
      const analysis = analyzePreset(preset.id);
      const cert = analysis.minCut.certificate;
      if (analysis.totalAttackPaths === 0) {
        expect(cert).toBeUndefined();
        continue;
      }
      expect(cert).toBeDefined();
      expect(cert?.witnessPaths.length ?? 0).toBeLessThanOrEqual(analysis.minCut.checkpoints.length);
      expectDisjoint(cert?.witnessPaths ?? []);
      expect(cert?.proven).toBe(true);
    }
  });

  it("falls back to the exhaustive-search proof when no packing matches the cut (ν < τ)", () => {
    // Triangle {a,b} {b,c} {a,c}: any two chains overlap (ν = 1) but one gate cannot hit all three (τ = 2).
    const paths = [chain("p1", ["a", "b", "b"]), chain("p2", ["b", "c", "c"]), chain("p3", ["a", "c", "c"])];
    expect(findDisjointChainPacking(paths, 2)).toHaveLength(1);
    const cert = computeOptimalityCertificate(paths, 2, "exact_hitting_set");
    expect(cert?.method).toBe("exhaustive_search");
    expect(cert?.proven).toBe(true);
    expect(cert?.lowerBound).toBe(1);

    const greedy = computeOptimalityCertificate(paths, 2, "greedy_fallback");
    expect(greedy?.method).toBe("not_proven");
    expect(greedy?.proven).toBe(false);
  });

  it("finds the maximum packing even when the first disjoint choice is a trap", () => {
    // Greedy by order would take {a,b} and block both {a,c} and {b,d}; the optimum is {a,c} + {b,d}.
    const paths = [chain("trap", ["a", "b", "b"]), chain("x", ["a", "c", "c"]), chain("y", ["b", "d", "d"])];
    const packing = findDisjointChainPacking(paths, 2);
    expect(packing.map((w) => w.pathId).sort()).toEqual(["x", "y"]);
    expectDisjoint(packing);
  });
});
