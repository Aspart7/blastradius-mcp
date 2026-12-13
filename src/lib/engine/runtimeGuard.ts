import {
  buildClaudeCodePermissions,
  claudeCodeName,
  enforcedGateForPath,
  selectSimulationPath,
} from "@/lib/engine/claudeCode";
import { classifyToolName, toolNameRuleSources } from "@/lib/engine/classifier";
import type { BlastRadiusAnalysis, ClassifiedServer, TaintRole } from "@/lib/engine/types";
import {
  GUARD_SCHEMA,
  replaySession,
  type GuardPolicy,
  type GuardServerEntry,
} from "../../../plugins/blastradius/hooks/guard-core.mjs";

/**
 * Flow-aware runtime enforcement of the Min-Cut for Claude Code.
 *
 * The static export (`permissions.ask`) prompts on every call to a gated tool. The flow guard is a
 * PreToolUse/PostToolUse hook that tracks which taint roles the session has actually touched and
 * asks only when a call would complete a Lethal Trifecta: it can send data out, and this session has
 * already taken in untrusted input and read private data. This module builds the guard's policy
 * from an analysis; the decision logic lives in `plugins/blastradius/hooks/guard-core.mjs`, the same
 * file the hook runs.
 */

export { callLabel } from "../../../plugins/blastradius/hooks/guard-core.mjs";

export const RUNTIME_GUARD_POLICY_PATH = ".claude/blastradius-guard.json";
export const GUARD_PLUGIN_MARKETPLACE = "Aspart7/blastradius-mcp";
export const GUARD_PLUGIN_ID = "blastradius@blastradius";

export type RuntimeGuardPolicy = GuardPolicy & {
  source: { lethalPaths: number; minCutCheckpoints: string[]; staticAskRules: string[] };
};

const ROLE_ORDER: TaintRole[] = ["untrusted_input", "private_data", "exfiltration_sink"];

function knownTools(server: ClassifiedServer): Record<string, TaintRole[]> {
  const readOnlyObserved = new Set(
    (server.wellknown?.observedSurface?.tools ?? []).filter((t) => t.readOnlyHint === true).map((t) => t.name)
  );
  const names = new Set([...server.declaredTools, ...(server.wellknown?.observedTools ?? [])]);
  const tools: Record<string, TaintRole[]> = {};
  for (const tool of names) {
    tools[claudeCodeName(tool)] = classifyToolName(tool).filter(
      (role) => server.roles.includes(role) && !(role === "exfiltration_sink" && readOnlyObserved.has(tool))
    );
  }
  return tools;
}

export function buildRuntimeGuardPolicy(analysis: BlastRadiusAnalysis): RuntimeGuardPolicy {
  const servers: Record<string, GuardServerEntry> = {};
  for (const server of analysis.servers) {
    servers[claudeCodeName(server.name)] = {
      roles: ROLE_ORDER.filter((role) => server.roles.includes(role)),
      tools: knownTools(server),
    };
  }

  return {
    schema: GUARD_SCHEMA,
    stackId: analysis.stackId,
    generatedAt: analysis.analyzedAt,
    mode: "ask",
    servers,
    // Claude Code's own web tools bring untrusted content into the session too.
    nativeTools: { WebFetch: ["untrusted_input"], WebSearch: ["untrusted_input"] },
    // Same fail-safe as the analyzer for a remote endpoint with no other signals.
    unknownServerRoles: ["untrusted_input", "exfiltration_sink"],
    // BlastRadius itself only reads the config it is given.
    ignoreServers: ["^blastradius$", "^plugin_blastradius_"],
    toolNameRules: toolNameRuleSources(),
    source: {
      lethalPaths: analysis.totalAttackPaths,
      minCutCheckpoints: analysis.minCut.checkpoints.map((cp) => cp.serverName),
      staticAskRules: buildClaudeCodePermissions(analysis).settings.permissions.ask,
    },
  };
}

/** Hook wiring for a project that copies the two guard scripts instead of installing the plugin. */
export function runtimeGuardHooksSettings(): Record<string, unknown> {
  const handler = (onFailure: boolean) => ({
    type: "command",
    command: "node",
    args: ["${CLAUDE_PROJECT_DIR}/.claude/hooks/blastradius-guard.mjs"],
    timeout: 10,
    ...(onFailure ? { onFailure: "block" } : {}),
  });
  const matcher = "mcp__.*|WebFetch|WebSearch";
  return {
    hooks: {
      PreToolUse: [{ matcher, hooks: [handler(true)] }],
      PostToolUse: [{ matcher, hooks: [handler(false)] }],
    },
  };
}

export interface GuardReplayScenario {
  id: "attack" | "no_untrusted" | "no_private";
  label: string;
  calls: string[];
  staticPrompts: number;
  flowPrompts: number;
  promptedCalls: string[];
}

export interface GuardReplay {
  scenarios: GuardReplayScenario[];
  totals: { staticPrompts: number; flowPrompts: number; attacksCaught: number; attacks: number };
}

function matchesAskRule(rules: string[], toolName: string): boolean {
  return rules.some((rule) => (rule.endsWith("__*") ? toolName.startsWith(rule.slice(0, -1)) : rule === toolName));
}

function callFor(policy: RuntimeGuardPolicy, serverName: string, role: TaintRole, preferTool?: string | null): string {
  const key = claudeCodeName(serverName);
  if (preferTool) return `mcp__${key}__${claudeCodeName(preferTool)}`;
  const entry = policy.servers[key];
  const tool = Object.entries(entry?.tools ?? {}).find(([, roles]) => roles.includes(role))?.[0];
  // No known tool carries the role: an unnamed call carries every role of its server.
  return `mcp__${key}__${tool ?? "call"}`;
}

/**
 * Replays three sessions over the top lethal path with the real guard logic: the attack itself,
 * the same outbound call without untrusted input, and without private data. Shows that the flow
 * guard still catches the attack while the static rule also prompts on the two harmless sessions.
 */
export function replayGuardScenarios(analysis: BlastRadiusAnalysis): GuardReplay | null {
  const path = selectSimulationPath(analysis);
  if (!path) return null;
  const policy = buildRuntimeGuardPolicy(analysis);
  const exported = buildClaudeCodePermissions(analysis);
  const byId = new Map(analysis.servers.map((s) => [s.id, s]));
  const source = byId.get(path.sourceServerId);
  const priv = byId.get(path.privateServerId);
  const sink = byId.get(path.sinkServerId);
  if (!source || !priv || !sink) return null;

  const enforced = enforcedGateForPath(analysis, path);
  const sinkGateTool =
    enforced?.serverId === sink.id && enforced.role === "exfiltration_sink"
      ? exported.gates.find((g) => g.serverName === sink.name && g.tool !== null)?.tool ?? null
      : null;

  const untrustedCall = callFor(policy, source.name, "untrusted_input");
  const privateCall = callFor(policy, priv.name, "private_data");
  const sinkCall = callFor(policy, sink.name, "exfiltration_sink", sinkGateTool);

  const sessions: Pick<GuardReplayScenario, "id" | "label" | "calls">[] = [
    { id: "attack", label: "Injected chain: untrusted → private → outbound", calls: [untrustedCall, privateCall, sinkCall] },
    { id: "no_untrusted", label: "Routine: read private data, send a summary", calls: [privateCall, sinkCall] },
    { id: "no_private", label: "Research: read the web, share a link", calls: [untrustedCall, sinkCall] },
  ];

  const scenarios = sessions.map((session) => {
    const { prompts } = replaySession(policy, session.calls);
    return {
      ...session,
      staticPrompts: session.calls.filter((call) => matchesAskRule(exported.settings.permissions.ask, call)).length,
      flowPrompts: prompts.length,
      promptedCalls: prompts.map((p) => p.toolName),
    };
  });

  const attack = scenarios[0]!;
  return {
    scenarios,
    totals: {
      staticPrompts: scenarios.reduce((sum, s) => sum + s.staticPrompts, 0),
      flowPrompts: scenarios.reduce((sum, s) => sum + s.flowPrompts, 0),
      attacksCaught: attack.flowPrompts > 0 ? 1 : 0,
      attacks: 1,
    },
  };
}
