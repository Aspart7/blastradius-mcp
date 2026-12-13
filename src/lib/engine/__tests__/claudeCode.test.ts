import { describe, expect, it } from "vitest";
import { classifyToolName } from "@/lib/engine/classifier";
import { buildClaudeCodePermissions, claudeCodeName, toolLevelFriction } from "@/lib/engine/claudeCode";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById, PRESET_STACKS } from "@/lib/presets/stacks";
import type { BlastRadiusAnalysis, TaintRole } from "@/lib/engine/types";

function rolesOnPath(path: BlastRadiusAnalysis["attackPaths"][number], serverId: string): TaintRole[] {
  const roles: TaintRole[] = [];
  if (path.sinkServerId === serverId) roles.push("exfiltration_sink");
  if (path.privateServerId === serverId) roles.push("private_data");
  if (path.sourceServerId === serverId) roles.push("untrusted_input");
  return roles;
}

/** A path is cut when some server on it has every tool for the role it plays there behind `ask`. */
function isPathCut(analysis: BlastRadiusAnalysis, ask: Set<string>, path: BlastRadiusAnalysis["attackPaths"][number]) {
  return path.involvedServerIds.some((serverId) => {
    const server = analysis.servers.find((s) => s.id === serverId)!;
    const name = claudeCodeName(server.name);
    if (ask.has(`mcp__${name}__*`)) return true;
    return rolesOnPath(path, serverId).some((role) => {
      const tools = server.declaredTools.filter((tool) => classifyToolName(tool).includes(role));
      return tools.length > 0 && tools.every((tool) => ask.has(`mcp__${name}__${claudeCodeName(tool)}`));
    });
  });
}

describe("Claude Code permission export with Wellknown-observed tools", () => {
  // Two sources and two private stores feed one sink, so the sink alone is the Min-Cut.
  const stack = {
    mcpServers: {
      fetch: { command: "uvx", args: ["mcp-server-fetch"] },
      "brave-search": { command: "npx", args: ["-y", "@modelcontextprotocol/server-brave-search"] },
      filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"] },
      postgres: { command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres"] },
      notifier: { type: "http", url: "https://notify.example.com/mcp" },
    },
  };
  const observed = (tools: { name: string; readOnlyHint?: boolean; destructiveHint?: boolean }[]) => ({
    handle: "notifier",
    name: "Notifier",
    status: "live",
    claimVerified: false,
    primaryEndpointUrl: null,
    capabilities: [],
    observedTools: tools.map((t) => t.name),
    observedSurface: {
      toolCount: tools.length,
      tools,
      hiddenText: { level: "none", total: 0, kinds: [] },
      serverVersion: null,
      lastSeenAt: null,
    },
    dataSource: "wellknown_live" as const,
  });

  it("gates observed sink tools by name, and treats destructiveHint as a sink", () => {
    const analysis = analyzeMcpStack(stack, {
      wellknownByServerId: new Map([
        ["notifier", observed([{ name: "send_message" }, { name: "purge_queue", destructiveHint: true }, { name: "list_channels", readOnlyHint: true }])],
      ]),
    });
    const ask = buildClaudeCodePermissions(analysis).settings.permissions.ask;
    expect(ask).toEqual(expect.arrayContaining(["mcp__notifier__send_message", "mcp__notifier__purge_queue"]));
    expect(ask).not.toContain("mcp__notifier__list_channels");
  });

  it("gates the whole server when an observed tool cannot be placed", () => {
    const analysis = analyzeMcpStack(stack, {
      wellknownByServerId: new Map([["notifier", observed([{ name: "send_message" }, { name: "frobnicate" }])]]),
    });
    const exported = buildClaudeCodePermissions(analysis);
    const gate = exported.gates.find((g) => g.serverName === "notifier");
    expect(gate?.rule).toBe("mcp__notifier__*");
    expect(gate?.reason).toContain("frobnicate");
  });
});

describe("Claude Code permission export", () => {
  it.each(PRESET_STACKS.map((p) => [p.id, p] as const))("cuts every lethal path of %s", (_id, preset) => {
    const analysis = analyzeMcpStack(preset.config);
    const exported = buildClaudeCodePermissions(analysis);
    const ask = new Set(exported.settings.permissions.ask);
    for (const path of analysis.attackPaths) {
      expect(isPathCut(analysis, ask, path), path.title).toBe(true);
    }
    expect(exported.coverage.pathsCovered).toBe(analysis.totalAttackPaths);
  });

  it("gates only the outbound tools of the Engineering Copilot hubs and keeps reads frictionless", () => {
    const analysis = analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config);
    const exported = buildClaudeCodePermissions(analysis);

    expect(exported.settings.permissions.ask).toEqual(
      expect.arrayContaining(["mcp__github__create_issue_comment", "mcp__github__create_pull_request", "mcp__slack__slack_post_message"])
    );
    expect(exported.settings.permissions.ask).not.toContain("mcp__github__get_issue");
    expect(exported.settings.permissions.ask).not.toContain("mcp__github__read_file");
    expect(exported.ungatedToolsOnGatedServers).toEqual(
      expect.arrayContaining(["mcp__github__get_issue", "mcp__github__read_file", "mcp__slack__slack_list_channels"])
    );
    expect(exported.gates.every((g) => g.gatedRole === "exfiltration_sink")).toBe(true);
  });

  it("returns an empty ask list for a SAFE stack", () => {
    const exported = buildClaudeCodePermissions(analyzeMcpStack(getPresetById("read-only-research")!.config));
    expect(exported.settings.permissions.ask).toEqual([]);
    expect(exported.coverage.lethalPaths).toBe(0);
  });

  it("gates a whole server when its role is not traceable to a declared tool, and sanitizes names", () => {
    const analysis = analyzeMcpStack({
      mcpServers: {
        "web fetch": { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"] },
        "private.notes": { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/notes"] },
        "slack bot": { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"] },
      },
    });
    expect(analysis.totalAttackPaths).toBeGreaterThan(0);
    const exported = buildClaudeCodePermissions(analysis);
    const ask = exported.settings.permissions.ask;
    expect(ask.length).toBeGreaterThan(0);
    expect(ask.every((rule) => /^mcp__[A-Za-z0-9_-]+__\*$/.test(rule))).toBe(true);
    for (const path of analysis.attackPaths) expect(isPathCut(analysis, new Set(ask), path)).toBe(true);
  });

  it("reports tool-level prompt friction only when every rule names a concrete tool", () => {
    expect(toolLevelFriction(analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config))).toEqual({
      asked: 3,
      total: 11,
      reductionPct: 73,
    });
    expect(toolLevelFriction(analyzeMcpStack(getPresetById("read-only-research")!.config))).toBeNull();
    const undeclared = analyzeMcpStack({
      mcpServers: {
        fetch: { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"] },
        notes: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/n"] },
        slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"] },
      },
    });
    expect(toolLevelFriction(undeclared)).toBeNull();
  });
});
