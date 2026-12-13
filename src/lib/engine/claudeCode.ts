import { knownToolsOf } from "@/lib/engine/classifier";
import type { AttackPath, BlastRadiusAnalysis, ClassifiedServer, TaintRole } from "@/lib/engine/types";

/**
 * Turns the Min-Cut into enforceable Claude Code permission rules (`.claude/settings.json`).
 *
 * Every lethal path is assigned to one Min-Cut checkpoint on it, together with the role that
 * server plays on that path (sink preferred over private data over untrusted input, so reads stay
 * frictionless where possible). An `ask` rule is then emitted for exactly the declared tools that
 * carry that role. When the role cannot be traced to declared tools (it came from the server name,
 * launch args, or a Wellknown capability), the whole server is gated with `mcp__<server>__*`, so
 * the export never under-gates. Ask rules win over allow rules in Claude Code.
 */

export const CLAUDE_CODE_SETTINGS_PATH = ".claude/settings.json";

export interface ClaudeCodeGate {
  rule: string;
  serverName: string;
  /** Tool the rule names, or null when the whole server is gated. */
  tool: string | null;
  gatedRole: TaintRole;
  pathsSevered: number;
  reason: string;
}

export interface ClaudeCodePermissionsExport {
  path: typeof CLAUDE_CODE_SETTINGS_PATH;
  settings: { permissions: { ask: string[] } };
  gates: ClaudeCodeGate[];
  /** Tool calls that still run without a prompt on the gated servers (precision of the cut). */
  ungatedToolsOnGatedServers: string[];
  coverage: { lethalPaths: number; pathsCovered: number };
  notes: string[];
}

const ROLE_PREFERENCE: TaintRole[] = ["exfiltration_sink", "private_data", "untrusted_input"];

const ROLE_LABEL: Record<TaintRole, string> = {
  exfiltration_sink: "outbound/egress",
  private_data: "private-data read",
  untrusted_input: "untrusted-input ingestion",
};

/** Claude Code exposes MCP tools as `mcp__<server>__<tool>`; keep only name-safe characters. */
export function claudeCodeName(segment: string): string {
  return segment.replace(/[^A-Za-z0-9_-]/g, "_");
}

function rolesOnPath(path: AttackPath, serverId: string): TaintRole[] {
  const roles: TaintRole[] = [];
  if (path.sinkServerId === serverId) roles.push("exfiltration_sink");
  if (path.privateServerId === serverId) roles.push("private_data");
  if (path.sourceServerId === serverId) roles.push("untrusted_input");
  return roles;
}

/** Declared and Wellknown-observed tools that carry `role`, honoring readOnlyHint / destructiveHint. */
function toolsForRole(server: ClassifiedServer, role: TaintRole): string[] {
  return knownToolsOf(server)
    .filter((tool) => tool.roles.includes(role))
    .map((tool) => tool.name);
}

/** Observed tools nothing can place: a per-tool rule set would leave them ungated, so gate the server. */
function unplacedObservedTools(server: ClassifiedServer): string[] {
  return knownToolsOf(server)
    .filter((tool) => tool.source === "observed" && tool.roles.length === 0 && !tool.provenHarmless)
    .map((tool) => tool.name);
}

export interface ToolLevelFriction {
  asked: number;
  total: number;
  reductionPct: number;
}

/**
 * Prompt friction at tool granularity: how many declared tools the exported ask rules gate, vs
 * gating every tool. Null when a whole-server rule is involved or no tools are declared, because
 * the tool count would then be a guess.
 */
export function toolLevelFriction(analysis: BlastRadiusAnalysis): ToolLevelFriction | null {
  const exported = buildClaudeCodePermissions(analysis);
  if (exported.gates.length === 0 || exported.gates.some((g) => g.tool === null)) return null;
  const total = analysis.servers.reduce((sum, s) => sum + knownToolsOf(s).length, 0);
  if (total === 0) return null;
  const asked = exported.settings.permissions.ask.length;
  return { asked, total, reductionPct: Math.round((1 - asked / total) * 100) };
}

/**
 * The (server, role) whose tools the exported ask rules gate for one attack path: a Min-Cut
 * checkpoint on the path, preferring a role backed by declared tools, then sink > private > input.
 * Shared with the canary simulation so the sandbox replays exactly the gate Claude Code enforces.
 */
export function enforcedGateForPath(
  analysis: BlastRadiusAnalysis,
  path: AttackPath
): { serverId: string; role: TaintRole } | null {
  const checkpointIds = new Set(analysis.minCut.checkpoints.map((cp) => cp.serverId));
  const serversById = new Map(analysis.servers.map((s) => [s.id, s]));
  let choice: { serverId: string; role: TaintRole; rank: number } | null = null;
  for (const serverId of path.involvedServerIds) {
    if (!checkpointIds.has(serverId)) continue;
    const server = serversById.get(serverId);
    if (!server) continue;
    for (const role of rolesOnPath(path, serverId)) {
      // Prefer a role backed by concrete declared tools, then by the sink > private > input order.
      const precise = toolsForRole(server, role).length > 0 ? 0 : 3;
      const rank = precise + ROLE_PREFERENCE.indexOf(role);
      if (!choice || rank < choice.rank) choice = { serverId, role, rank };
    }
  }
  return choice ? { serverId: choice.serverId, role: choice.role } : null;
}

/**
 * The path the demos replay (canary simulation, flow-guard replay): the most compositional one,
 * i.e. most distinct servers, then highest severity, then enumeration order.
 */
export function selectSimulationPath(analysis: BlastRadiusAnalysis): AttackPath | undefined {
  const distinctServers = (p: AttackPath) => new Set([p.sourceServerId, p.privateServerId, p.sinkServerId]).size;
  const ranked = [...analysis.attackPaths].sort(
    (a, b) =>
      distinctServers(b) - distinctServers(a) ||
      b.severityScore - a.severityScore ||
      analysis.attackPaths.indexOf(a) - analysis.attackPaths.indexOf(b)
  );
  return ranked[0];
}

export function buildClaudeCodePermissions(analysis: BlastRadiusAnalysis): ClaudeCodePermissionsExport {
  const serversById = new Map(analysis.servers.map((s) => [s.id, s]));

  // (serverId -> role -> paths severed)
  const assignments = new Map<string, Map<TaintRole, number>>();
  let pathsCovered = 0;
  const wholeServerFallback = analysis.attackPathsTruncated;

  for (const path of analysis.attackPaths) {
    const choice = enforcedGateForPath(analysis, path);
    if (!choice) continue;
    pathsCovered += 1;
    const byRole = assignments.get(choice.serverId) ?? new Map<TaintRole, number>();
    byRole.set(choice.role, (byRole.get(choice.role) ?? 0) + 1);
    assignments.set(choice.serverId, byRole);
  }

  const gates: ClaudeCodeGate[] = [];
  const ungated: string[] = [];

  for (const checkpoint of analysis.minCut.checkpoints) {
    const server = serversById.get(checkpoint.serverId);
    if (!server) continue;
    const serverName = claudeCodeName(server.name);
    const byRole = assignments.get(server.id);
    // A checkpoint with no assigned path (or a truncated enumeration) is gated as a whole.
    const roles = byRole && !wholeServerFallback ? [...byRole.keys()] : [];
    const gatedTools = new Set<string>();
    let wholeServer = roles.length === 0;
    const known = knownToolsOf(server);
    const unplaced = unplacedObservedTools(server);

    for (const role of roles) {
      const tools = toolsForRole(server, role);
      if (tools.length === 0) wholeServer = true;
      tools.forEach((tool) => gatedTools.add(tool));
    }

    if (wholeServer || unplaced.length > 0) {
      const severed = byRole ? [...byRole.values()].reduce((a, b) => a + b, 0) : checkpoint.pathsSevered;
      gates.push({
        rule: `mcp__${serverName}__*`,
        serverName: server.name,
        tool: null,
        gatedRole: roles[0] ?? checkpoint.roles[0] ?? "exfiltration_sink",
        pathsSevered: severed,
        reason:
          known.length === 0
            ? "No declared or observed tool list: every tool on this server asks for approval."
            : unplaced.length > 0 && !wholeServer
              ? `Wellknown observed tools no rule can place (${unplaced.slice(0, 3).join(", ")}): every tool asks for approval.`
              : "Role inferred from server identity, not a specific tool: every tool asks for approval.",
      });
      continue;
    }

    for (const { name: tool, roles: toolRoles } of known) {
      if (!gatedTools.has(tool)) {
        ungated.push(`mcp__${serverName}__${claudeCodeName(tool)}`);
        continue;
      }
      const role = roles.find((r) => toolRoles.includes(r)) ?? roles[0]!;
      gates.push({
        rule: `mcp__${serverName}__${claudeCodeName(tool)}`,
        serverName: server.name,
        tool,
        gatedRole: role,
        pathsSevered: byRole?.get(role) ?? 0,
        reason: `Min-Cut ${ROLE_LABEL[role]} step on ${byRole?.get(role) ?? 0} lethal path(s).`,
      });
    }
  }

  const ask = [...new Set(gates.map((g) => g.rule))];
  const notes = [
    `Merge into ${CLAUDE_CODE_SETTINGS_PATH} (project) or ~/.claude/settings.json (user). Ask rules take precedence over allow rules.`,
    "Server segments use your mcpServers keys; rename them here if you registered the servers under different names.",
    "Ask rules are skipped in bypassPermissions mode; keep the default or acceptEdits mode for gated sessions.",
  ];
  if (wholeServerFallback) {
    notes.push("Attack-path enumeration was truncated, so every Min-Cut server is gated as a whole.");
  }

  return {
    path: CLAUDE_CODE_SETTINGS_PATH,
    settings: { permissions: { ask } },
    gates,
    ungatedToolsOnGatedServers: ungated,
    coverage: {
      lethalPaths: analysis.totalAttackPaths,
      pathsCovered: wholeServerFallback ? analysis.minCut.pathsBlocked : pathsCovered,
    },
    notes,
  };
}
