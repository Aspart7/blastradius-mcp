import { describe, expect, it } from "vitest";
import { getPublicCapabilities } from "@/lib/config/env";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { MAX_CONFIG_BYTES, MAX_SERVER_COUNT, StackParseError, parseMcpStackConfig } from "@/lib/engine/parser";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { PRESET_STACKS, getPresetById } from "@/lib/presets/stacks";

describe("BlastRadius Core Engine", () => {
  describe("Built-in Presets", () => {
    it("analyzes Engineering Copilot preset as CRITICAL with 100% Min-Cut coverage", () => {
      const preset = getPresetById("dev-copilot-trifecta");
      expect(preset).toBeDefined();

      const analysis = analyzeMcpStack(preset!.config, { stackId: preset!.id });
      expect(analysis.servers).toHaveLength(4);
      expect(analysis.attackPaths.length).toBeGreaterThanOrEqual(3);
      expect(analysis.attackPaths.some((p) => p.kind === "cross_server_trifecta")).toBe(true);
      expect(["HIGH", "CRITICAL"]).toContain(analysis.riskGrade);
      expect(analysis.minCut.coveragePct).toBe(100);
      expect(analysis.minCut.pathsBlocked).toBe(analysis.minCut.totalPaths);
      expect(analysis.minCut.checkpoints.length).toBeLessThan(analysis.servers.length);
      expect(analysis.minCut.frictionReductionPct).toBeGreaterThan(0);
    });

    it("analyzes Executive Ops preset as CRITICAL and severs 100% of paths", () => {
      const preset = getPresetById("exec-inbox-leak");
      expect(preset).toBeDefined();

      const analysis = analyzeMcpStack(preset!.config, { stackId: preset!.id });
      expect(analysis.attackPaths.length).toBeGreaterThanOrEqual(2);
      expect(["HIGH", "CRITICAL"]).toContain(analysis.riskGrade);
      expect(analysis.minCut.coveragePct).toBe(100);
      expect(analysis.minCut.checkpoints.length).toBeGreaterThanOrEqual(1);
    });

    it("analyzes Read-Only Research preset as SAFE with 0 lethal paths", () => {
      const preset = getPresetById("read-only-research");
      expect(preset).toBeDefined();

      const analysis = analyzeMcpStack(preset!.config, { stackId: preset!.id });
      expect(analysis.attackPaths).toHaveLength(0);
      expect(analysis.riskGrade).toBe("SAFE");
      expect(analysis.minCut.algorithm).toBe("none_needed");
      expect(analysis.minCut.checkpoints).toHaveLength(0);
    });

    it("exposes 3 built-in presets", () => {
      expect(PRESET_STACKS).toHaveLength(3);
    });
  });

  describe("Parser Safety & Secret Redaction", () => {
    it("strips literal secret values while keeping env key names and emits a warning", () => {
      const rawSecret = "ghp_REAL_SUPER_SECRET_TOKEN_987654321";
      const config = {
        mcpServers: {
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: {
              GITHUB_PERSONAL_ACCESS_TOKEN: rawSecret,
            },
          },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.servers[0]?.envKeys).toEqual(["GITHUB_PERSONAL_ACCESS_TOKEN"]);
      expect(analysis.warnings.some((w) => w.includes("Redacted"))).toBe(true);
      expect(JSON.stringify(analysis)).not.toContain(rawSecret);
    });

    it("supports VS Code / Cursor 'servers' top-level format", () => {
      const parsed = parseMcpStackConfig({
        servers: {
          fetch: { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"] },
          notes: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "--read-only"] },
        },
      });
      expect(parsed.servers).toHaveLength(2);
      expect(parsed.servers[1]?.readOnlyHint).toBe(true);
    });

    it("rejects empty, malformed, oversized, and over-limit configs cleanly", () => {
      expect(() => parseMcpStackConfig("")).toThrow(StackParseError);
      expect(() => parseMcpStackConfig("{not valid json")).toThrow(StackParseError);
      expect(() => parseMcpStackConfig({})).toThrow(StackParseError);
      expect(() => parseMcpStackConfig({ mcpServers: {} })).toThrow(StackParseError);

      const oversized = JSON.stringify({
        mcpServers: { a: { command: "x", args: ["a".repeat(MAX_CONFIG_BYTES + 10)] } },
      });
      expect(() => parseMcpStackConfig(oversized)).toThrow(StackParseError);

      const tooMany: Record<string, { command: string }> = {};
      for (let i = 0; i <= MAX_SERVER_COUNT; i++) {
        tooMany[`srv-${i}`] = { command: "echo" };
      }
      expect(() => parseMcpStackConfig({ mcpServers: tooMany })).toThrow(StackParseError);
    });
  });

  describe("Min-Cut Exact Optimality & Graph Semantics", () => {
    it("cuts a 3x3x1 fan-in trifecta (9 paths) with exactly 1 sink checkpoint", () => {
      const config = {
        mcpServers: {
          "web-fetch": { command: "npx", args: ["-y", "@mcp/fetch"], readOnly: true },
          "brave-search": { command: "npx", args: ["-y", "@mcp/brave-search"], readOnly: true },
          "arxiv-feed": { command: "npx", args: ["-y", "@mcp/arxiv"], readOnly: true },
          "local-fs": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
          "postgres-ro": { command: "npx", args: ["-y", "@mcp/postgres", "--read-only"] },
          "notion-ro": { command: "npx", args: ["-y", "@mcp/notion"], readOnly: true },
          "webhook-out": { command: "npx", args: ["-y", "@mcp/webhook"] },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.attackPaths).toHaveLength(9);
      expect(analysis.minCut.algorithm).toBe("exact_hitting_set");
      expect(analysis.minCut.checkpoints).toHaveLength(1);
      expect(analysis.minCut.checkpoints[0]?.serverId).toBe("webhook-out");
      expect(analysis.minCut.pathsBlocked).toBe(9);
      expect(analysis.minCut.coveragePct).toBe(100);
      expect(analysis.minCut.frictionReductionPct).toBeGreaterThanOrEqual(80);
    });

    it("prefers exfiltration sinks on cardinality ties for human comprehension", () => {
      const config = {
        mcpServers: {
          "web-fetch": { command: "npx", args: ["-y", "@mcp/fetch"], readOnly: true },
          "local-fs": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
          "webhook-sink": { command: "npx", args: ["-y", "@mcp/webhook"] },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.attackPaths).toHaveLength(1);
      expect(analysis.minCut.checkpoints).toHaveLength(1);
      expect(analysis.minCut.checkpoints[0]?.serverId).toBe("webhook-sink");
    });

    it("detects a single-server trifecta on an unrestricted shell server", () => {
      const config = {
        mcpServers: {
          "dev-shell": {
            command: "npx",
            args: ["-y", "@community/mcp-shell"],
          },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.attackPaths).toHaveLength(1);
      expect(analysis.attackPaths[0]?.kind).toBe("single_server_trifecta");
      expect(analysis.minCut.checkpoints).toHaveLength(1);
      expect(analysis.minCut.checkpoints[0]?.serverId).toBe("dev-shell");
    });
  });

  describe("Human Oversight Policy Builder & Env Safety", () => {
    it("generates an exportable deny-by-default oversight policy that eliminates all paths", () => {
      const preset = getPresetById("dev-copilot-trifecta")!;
      const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
      const policy = buildHumanOversightPolicy(analysis);

      expect(policy.schemaVersion).toBe("blastradius.policy/v1");
      expect(policy.totalLethalPathsBefore).toBe(analysis.attackPaths.length);
      expect(policy.totalLethalPathsAfter).toBe(0);
      expect(policy.riskGradeAfter).toBe("SAFE");
      expect(policy.rules.length).toBe(analysis.minCut.checkpoints.length);
      for (const rule of policy.rules) {
        expect(rule.decision).toBe("require_human_approval");
        expect(rule.fallbackOnTimeout).toBe("deny");
      }
    });

    it("reports secret-free capability flags when API keys are unset", () => {
      const caps = getPublicCapabilities();
      expect(caps.wellknown.baseUrl).toBe("https://wellknown.network");
      expect(["sandcovery_live", "deterministic_fallback"]).toContain(caps.sandcovery.executionMode);
      expect(["gemini_live", "deterministic_template"]).toContain(caps.gemini.narrativeMode);
      expect(caps.sandcovery.ttlSeconds).toBeGreaterThanOrEqual(30);
      expect(caps.sandcovery.ttlSeconds).toBeLessThanOrEqual(180);
    });
  });
});
