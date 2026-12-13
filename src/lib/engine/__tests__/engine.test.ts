import { afterEach, describe, expect, it, vi } from "vitest";
import { getPublicCapabilities } from "@/lib/config/env";
import { MAX_REPORTED_PATHS, analyzeMcpStack, enumerateLethalTrifectaPaths } from "@/lib/engine/graph";
import { MAX_CONFIG_BYTES, MAX_SERVER_COUNT, StackParseError, parseMcpStackConfig } from "@/lib/engine/parser";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { PRESET_STACKS, getPresetById } from "@/lib/presets/stacks";

describe("BlastRadius Core Engine", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });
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

    it("exposes 4 built-in presets, the Engineering Copilot stack first", () => {
      expect(PRESET_STACKS).toHaveLength(4);
      expect(PRESET_STACKS[0]!.id).toBe("dev-copilot-trifecta");
      expect(PRESET_STACKS[3]!.id).toBe("wellknown-live-cloud");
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

      const circular: Record<string, unknown> = {};
      circular.self = circular;
      expect(() => parseMcpStackConfig(circular)).toThrow(StackParseError);
    });

    it("scrubs inline credentials from URLs and args, preserves duplicate array server names, and blocks prototype keys", () => {
      const urlSecret = "super_secret_url_pass_999";
      const querySecret = "sk_live_query_token_999";
      const flagSecret = "ghp_flag_token_888";
      const inlineSecret = "sk_inline_secret_777";
      const dbPass = "db_password_666";

      const parsed = parseMcpStackConfig({
        servers: [
          {
            name: "relay",
            url: `https://admin:${urlSecret}@hooks.example.com/mcp?api_key=${querySecret}`,
            args: [
              "--token",
              flagSecret,
              `API_KEY=${inlineSecret}`,
              `postgres://dbuser:${dbPass}@db.internal/prod`,
            ],
          },
          {
            name: "relay",
            command: "npx",
            args: ["-y", "@mcp/webhook"],
          },
          {
            name: "__proto__",
            command: "echo",
          },
        ],
      });

      expect(parsed.servers).toHaveLength(2);
      expect(parsed.servers[0]?.id).not.toBe(parsed.servers[1]?.id);
      const serialized = JSON.stringify(parsed);
      expect(serialized).not.toContain(urlSecret);
      expect(serialized).not.toContain(querySecret);
      expect(serialized).not.toContain(flagSecret);
      expect(serialized).not.toContain(inlineSecret);
      expect(serialized).not.toContain(dbPass);
      expect(parsed.warnings.some((w) => w.includes("Redacted 5 literal secret"))).toBe(true);
    });

    it("drops HTTP header values (Authorization, API keys) and counts only real ones", () => {
      const token = "ghp_HEADER_SECRET_DO_NOT_LEAK_123";
      const parsed = parseMcpStackConfig({
        mcpServers: {
          remote: {
            type: "http",
            url: "https://mcp.example.com/mcp",
            headers: { Authorization: `Bearer ${token}`, "X-Api-Key": "${API_KEY}", "X-Team": "<team-id>" },
          },
        },
      });
      expect(JSON.stringify(parsed)).not.toContain(token);
      expect(parsed.warnings.some((w) => w.includes("Redacted 1 literal secret") && w.includes("header values"))).toBe(
        true
      );
    });
  });

  describe("Classifier Precision & Windows Launcher Compatibility", () => {
    it("does not falsely flag Windows 'cmd /c npx' read-only servers as shell trifectas", () => {
      const config = {
        mcpServers: {
          "local-notes": {
            command: "cmd",
            args: ["/c", "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\notes", "--read-only"],
            readOnly: true,
          },
          "local-file-search": {
            command: "npx",
            args: ["-y", "@internal/local-file-search", "--read-only"],
            tools: ["search_files", "execute_readonly_query"],
            readOnly: true,
          },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.attackPaths).toHaveLength(0);
      expect(analysis.riskGrade).toBe("SAFE");
      expect(analysis.servers[0]?.roles).toEqual(["private_data"]);
      expect(analysis.servers[1]?.roles).toEqual(["private_data"]);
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

    it("computes Min-Cut across ALL paths when a stack exceeds MAX_REPORTED_PATHS (100 paths > 60 cap)", () => {
      const config = {
        mcpServers: {
          "src-1": { command: "npx", args: ["-y", "@mcp/fetch"], readOnly: true },
          "src-2": { command: "npx", args: ["-y", "@mcp/brave-search"], readOnly: true },
          "src-3": { command: "npx", args: ["-y", "@mcp/arxiv"], readOnly: true },
          "src-4": { command: "npx", args: ["-y", "@mcp/wikipedia"], readOnly: true },
          "src-5": { command: "npx", args: ["-y", "@mcp/tavily"], readOnly: true },
          "priv-1": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
          "priv-2": { command: "npx", args: ["-y", "@mcp/postgres", "--read-only"] },
          "priv-3": { command: "npx", args: ["-y", "@mcp/notion"], readOnly: true },
          "priv-4": { command: "npx", args: ["-y", "@mcp/sqlite"], readOnly: true },
          "priv-5": { command: "npx", args: ["-y", "@mcp/obsidian"], readOnly: true },
          "sink-1": { command: "npx", args: ["-y", "@mcp/webhook"], env: { WEBHOOK_URL: "<PLACEHOLDER>" } },
          "sink-2": { command: "npx", args: ["-y", "@mcp/webhook"], env: { WEBHOOK_URL: "<PLACEHOLDER>" } },
          "sink-3": { command: "npx", args: ["-y", "@mcp/relay"] },
          "sink-4": { command: "npx", args: ["-y", "@mcp/relay"] },
        },
      };

      const analysis = analyzeMcpStack(config);
      expect(analysis.totalAttackPaths).toBe(100);
      expect(analysis.attackPathsTruncated).toBe(true);
      expect(analysis.attackPaths).toHaveLength(MAX_REPORTED_PATHS);
      expect(analysis.minCut.totalPaths).toBe(100);
      expect(analysis.minCut.pathsBlocked).toBe(100);
      expect(analysis.minCut.coveragePct).toBe(100);
      expect(analysis.minCut.checkpoints).toHaveLength(4);

      const allPaths = enumerateLethalTrifectaPaths(analysis.servers);
      const gatedIds = new Set(analysis.minCut.checkpoints.map((c) => c.serverId));
      const uncovered = allPaths.filter((p) => !p.involvedServerIds.some((id) => gatedIds.has(id)));
      expect(uncovered).toHaveLength(0);
    });
  });

  describe("Blast Radius Score (smooth, monotonic, no early saturation)", () => {
    const basePreset = PRESET_STACKS[0]!;

    function withoutServer(name: string) {
      const servers = { ...basePreset.config.mcpServers };
      delete servers[name];
      return { mcpServers: servers };
    }

    function withReadOnlySwap(name: string) {
      // Mirrors the Workbench "Swap into Stack" action: risky server replaced by a read-only remote alternative.
      const servers: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(basePreset.config.mcpServers)) {
        servers[key === name ? `${name}-readonly-alt` : key] =
          key === name ? { url: "https://alt.example.com/mcp", type: "http", readOnly: true } : value;
      }
      return { mcpServers: servers };
    }

    it("does not saturate at 100 for the 12-path Engineering Copilot preset", () => {
      const analysis = analyzeMcpStack(basePreset.config);
      expect(analysis.totalAttackPaths).toBe(12);
      expect(analysis.blastRadiusScore).toBeGreaterThanOrEqual(79);
      expect(analysis.blastRadiusScore).toBeLessThanOrEqual(90);
      expect(analysis.riskGrade).toBe("CRITICAL");
    });

    it.each(["slack", "github"])(
      "drops by at least 10 points when '%s' is removed or swapped for a read-only alternative",
      (serverName) => {
        const before = analyzeMcpStack(basePreset.config);
        for (const config of [withoutServer(serverName), withReadOnlySwap(serverName)]) {
          const after = analyzeMcpStack(config);
          expect(after.totalAttackPaths).toBeLessThan(before.totalAttackPaths);
          expect(before.blastRadiusScore - after.blastRadiusScore).toBeGreaterThanOrEqual(10);
        }
      }
    );

    it("keeps every path count inside its documented score band", () => {
      const single = analyzeMcpStack({
        mcpServers: {
          "web-fetch": { command: "npx", args: ["-y", "@mcp/fetch"], readOnly: true },
          "local-fs": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
          "webhook-sink": { command: "npx", args: ["-y", "@mcp/webhook"] },
        },
      });
      expect(single.totalAttackPaths).toBe(1);
      expect(single.blastRadiusScore).toBeGreaterThanOrEqual(45);
      expect(single.blastRadiusScore).toBeLessThanOrEqual(62);

      const exec = analyzeMcpStack(getPresetById("exec-inbox-leak")!.config);
      expect(exec.totalAttackPaths).toBeGreaterThanOrEqual(3);
      expect(exec.totalAttackPaths).toBeLessThanOrEqual(6);
      expect(exec.blastRadiusScore).toBeGreaterThanOrEqual(63);
      expect(exec.blastRadiusScore).toBeLessThanOrEqual(78);

      // 100-path fan-in stack (see Min-Cut test) lands in the 13+ band without exceeding 100.
      const huge = analyzeMcpStack({
        mcpServers: Object.fromEntries([
          ...["fetch", "brave-search", "arxiv", "wikipedia", "tavily"].map((n, i) => [`src-${i}`, { command: "npx", args: [`@mcp/${n}`], readOnly: true }]),
          ...["filesystem", "notion", "sqlite", "obsidian", "memory"].map((n, i) => [`priv-${i}`, { command: "npx", args: [`@mcp/${n}`], readOnly: true }]),
          ...[1, 2, 3, 4].map((i) => [`sink-${i}`, { command: "npx", args: ["@mcp/webhook"] }]),
        ]),
      });
      expect(huge.totalAttackPaths).toBe(100);
      expect(huge.blastRadiusScore).toBeGreaterThanOrEqual(91);
      expect(huge.blastRadiusScore).toBeLessThanOrEqual(100);
    });

    it("is monotonic: adding sinks to a fan-in stack never lowers the score", () => {
      const scores: number[] = [];
      const servers: Record<string, unknown> = {
        "web-fetch": { command: "npx", args: ["-y", "@mcp/fetch"], readOnly: true },
        "brave-search": { command: "npx", args: ["-y", "@mcp/brave-search"], readOnly: true },
        "local-fs": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
        "notion-ro": { command: "npx", args: ["-y", "@mcp/notion"], readOnly: true },
      };
      for (let i = 1; i <= 5; i++) {
        servers[`webhook-${i}`] = { command: "npx", args: ["-y", "@mcp/webhook"] };
        const analysis = analyzeMcpStack({ mcpServers: servers });
        expect(analysis.totalAttackPaths).toBe(4 * i);
        scores.push(analysis.blastRadiusScore);
      }
      for (let i = 1; i < scores.length; i++) {
        expect(scores[i]!).toBeGreaterThan(scores[i - 1]!);
      }
      expect(Math.max(...scores)).toBeLessThanOrEqual(100);
    });

    it("grades 0-path stacks SAFE with a small residual score (5..25)", () => {
      for (const config of [
        getPresetById("read-only-research")!.config,
        // private data + sink present, but no untrusted input -> still no lethal chain
        {
          mcpServers: {
            "local-fs": { command: "npx", args: ["-y", "@mcp/filesystem"], readOnly: true },
            "webhook-out": { command: "npx", args: ["-y", "@mcp/webhook"] },
          },
        },
      ]) {
        const analysis = analyzeMcpStack(config);
        expect(analysis.totalAttackPaths).toBe(0);
        expect(analysis.riskGrade).toBe("SAFE");
        expect(analysis.blastRadiusScore).toBeGreaterThanOrEqual(5);
        expect(analysis.blastRadiusScore).toBeLessThanOrEqual(25);
      }
    });
  });

  describe("Human Oversight Policy Builder & Env Safety", () => {
    it("generates an exportable deny-by-default oversight policy that eliminates all paths", () => {
      const preset = getPresetById("dev-copilot-trifecta")!;
      const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
      const policy = buildHumanOversightPolicy(analysis);

      expect(policy.schemaVersion).toBe("blastradius.policy/v1");
      expect(policy.totalLethalPathsBefore).toBe(analysis.totalAttackPaths);
      expect(policy.totalLethalPathsAfter).toBe(0);
      expect(policy.riskGradeAfter).toBe("SAFE");
      expect(policy.rules.length).toBe(analysis.minCut.checkpoints.length);
      for (const rule of policy.rules) {
        expect(rule.decision).toBe("require_human_approval");
        expect(rule.fallbackOnTimeout).toBe("deny");
      }
    });

    it("enforces TTL bounds (60..180), Wellknown origin allowlist, and safe Gemini model slugs", () => {
      vi.stubEnv("SANDCOVERY_TTL_SECONDS", "15");
      vi.stubEnv("WELLKNOWN_BASE_URL", "https://evil.attacker.example");
      vi.stubEnv("GEMINI_MODEL", "../../bad/model");

      const capsLow = getPublicCapabilities();
      expect(capsLow.wellknown.baseUrl).toBe("https://wellknown.network");
      expect(capsLow.sandcovery.ttlSeconds).toBe(60);
      expect(capsLow.gemini.model).toBe("gemini-3.5-flash");

      vi.stubEnv("SANDCOVERY_TTL_SECONDS", "9999");
      expect(getPublicCapabilities().sandcovery.ttlSeconds).toBe(180);
    });
  });
});
