import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById } from "@/lib/presets/stacks";

const load = (file: string) => JSON.parse(readFileSync(join(process.cwd(), "examples", file), "utf8")) as unknown;

describe("examples/ (used by README and the CI dogfood job)", () => {
  it("safe-research.mcp.json grades SAFE with zero lethal paths", () => {
    const analysis = analyzeMcpStack(load("safe-research.mcp.json") as Record<string, unknown>);
    expect(analysis.riskGrade).toBe("SAFE");
    expect(analysis.totalAttackPaths).toBe(0);
  });

  it("dev-copilot.mcp.json matches the Engineering Copilot preset (12 paths, 100% Min-Cut coverage)", () => {
    const analysis = analyzeMcpStack(load("dev-copilot.mcp.json") as Record<string, unknown>);
    const preset = analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config);
    expect(analysis.totalAttackPaths).toBe(preset.totalAttackPaths);
    expect(analysis.totalAttackPaths).toBe(12);
    expect(analysis.minCut.coveragePct).toBe(100);
  });
});
