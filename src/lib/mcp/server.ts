import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { RISKY_CAPABILITY } from "@/lib/adapters/saferAlternatives";
import { simulateBlastRadiusCanary } from "@/lib/adapters/sandcovery";
import { enrichServersWithWellknown, resolveSaferAlternatives } from "@/lib/adapters/wellknown";
import { getPublicCapabilities } from "@/lib/config/env";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { MAX_CONFIG_BYTES, parseMcpStackConfig, StackParseError } from "@/lib/engine/parser";
import { buildClaudeCodePermissions } from "@/lib/engine/claudeCode";
import { buildHumanOversightPolicy } from "@/lib/engine/policy";
import { buildTrustReceipt } from "@/lib/engine/receipt";
import {
  buildRuntimeGuardPolicy,
  GUARD_PLUGIN_INSTALL_CLI,
  GUARD_PLUGIN_INSTALL_SLASH,
  GUARD_PLUGIN_MARKETPLACE,
  replayGuardScenarios,
  RUNTIME_GUARD_POLICY_PATH,
  runtimeGuardHooksSettings,
} from "@/lib/engine/runtimeGuard";
import type {
  BlastRadiusAnalysis,
  RawStackInput,
  WellknownCandidateMatch,
  WellknownEnrichment,
} from "@/lib/engine/types";
import registryInsights from "@/data/registry-insights.json";
import { getPresetById, PRESET_STACKS } from "@/lib/presets/stacks";
import { tryConsumeLiveSandboxRun } from "@/lib/security/rateLimit";

export const MCP_SERVER_NAME = "blastradius";
export const MCP_SERVER_VERSION = "0.2.0";

export const MCP_TOOL_NAMES = [
  "analyze_mcp_stack",
  "compute_min_cut_policy",
  "simulate_blast_radius",
  "find_safer_mcp_alternatives",
] as const;

const MCP_INSTRUCTIONS =
  "BlastRadius detects compositional Lethal Trifecta attack paths (Untrusted Input -> Private Data -> " +
  "Exfiltration Sink) across a multi-server MCP stack and computes the minimum set of human-approval " +
  "checkpoints (Min-Cut) that severs all of them. Pass an mcp.json / claude_desktop_config.json as " +
  "`rawConfig` (JSON string or object) or a built-in `presetId`. Every result carries an explicit " +
  "provenance mode (wellknown_live / local_catalog_fallback, sandcovery_live / deterministic_fallback). " +
  "The `audit_mcp_stack` prompt walks through a full audit; the `blastradius://registry-insights` resource " +
  "holds the registry-wide scan of live MCP servers.";

const presetIds = PRESET_STACKS.map((preset) => preset.id);

const stackInputShape = {
  rawConfig: z
    .union([z.string().max(MAX_CONFIG_BYTES), z.record(z.unknown())])
    .optional()
    .describe(
      "mcp.json or claude_desktop_config.json content, as a JSON string or object with an `mcpServers` map (max 64 KB, 30 servers)."
    ),
  presetId: z
    .string()
    .max(80)
    .optional()
    .describe(`Built-in preset stack to analyze instead of rawConfig. One of: ${presetIds.join(", ")}.`),
  stackId: z.string().trim().min(1).max(80).optional().describe("Optional label echoed in results."),
};

class ToolInputError extends Error {}

interface StackInputArgs {
  rawConfig?: string | Record<string, unknown>;
  presetId?: string;
  stackId?: string;
}

function resolveStackInput(args: StackInputArgs): { raw: RawStackInput; stackId?: string } {
  if (args.presetId !== undefined) {
    const preset = getPresetById(args.presetId);
    if (!preset) {
      throw new ToolInputError(
        `Unknown presetId "${args.presetId}". Available presets: ${presetIds.join(", ")}.`
      );
    }
    return { raw: preset.config, stackId: args.stackId ?? preset.id };
  }
  if (args.rawConfig === undefined) {
    throw new ToolInputError("Provide either `rawConfig` (mcp.json content) or `presetId`.");
  }
  return { raw: args.rawConfig, stackId: args.stackId };
}

/** One sentence an agent can quote: why the Min-Cut cannot be smaller (see OptimalityCertificate). */
export function buildOptimalitySummary(analysis: BlastRadiusAnalysis): string {
  const cert = analysis.minCut.certificate;
  const gates = analysis.minCut.checkpoints.length;
  if (analysis.totalAttackPaths === 0 || !cert) {
    return "No Lethal Trifecta chain: no human gate is needed.";
  }
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  if (cert.method === "disjoint_packing") {
    if (gates === 1) {
      return "Proven optimal (ν = τ = 1): one gate cuts every chain, and any stack with a chain needs at least one.";
    }
    const titles = new Map(analysis.attackPaths.map((p) => [p.id, p.title]));
    const chains = cert.witnessPaths.map((w) => titles.get(w.pathId) ?? w.serverIds.join(" + ")).join("; ");
    return `Proven optimal (ν = τ = ${gates}): ${plural(cert.lowerBound, "server-disjoint chain")} (${chains}), so ${plural(gates - 1, "gate")} cannot cover them all.`;
  }
  if (cert.method === "exhaustive_search") {
    return `Proven optimal by exact hitting-set search: no set of ${plural(gates - 1, "gate")} cuts every chain (largest server-disjoint packing: ν = ${cert.lowerBound} < τ = ${gates}).`;
  }
  return `Not proven optimal: the greedy fallback uses ${plural(gates, "gate")}; at least ${cert.lowerBound} are required.`;
}

function jsonResult(payload: Record<string, unknown>): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

function errorResult(message: string): CallToolResult {
  return { isError: true, content: [{ type: "text", text: message }] };
}

/**
 * Converts expected input failures into MCP tool errors (isError) so the calling agent can self-correct,
 * while never leaking stack traces or internal details of unexpected failures.
 */
async function runTool(
  toolName: string,
  handler: () => Promise<Record<string, unknown>>
): Promise<CallToolResult> {
  try {
    return jsonResult(await handler());
  } catch (error) {
    if (error instanceof ToolInputError || error instanceof StackParseError) {
      return errorResult(error.message);
    }
    return errorResult(`Unexpected internal error while running ${toolName}.`);
  }
}

/**
 * Builds a fresh BlastRadius MCP server exposing the 4 hosted tools.
 * A new instance is created per HTTP request (stateless Streamable HTTP on Vercel serverless).
 */
export interface BlastRadiusMcpServerOptions {
  /** Rate-limit key for live Sandcovery runs (client IP from the HTTP request). */
  clientId?: string;
}

export function createBlastRadiusMcpServer(options: BlastRadiusMcpServerOptions = {}): McpServer {
  const server = new McpServer(
    { name: MCP_SERVER_NAME, version: MCP_SERVER_VERSION },
    { capabilities: { tools: {} }, instructions: MCP_INSTRUCTIONS }
  );

  server.registerTool(
    "analyze_mcp_stack",
    {
      title: "Analyze MCP Stack Blast Radius",
      description:
        "Parse an MCP stack config, classify each server into taint roles (untrusted_input, private_data, exfiltration_sink) with evidence, enumerate cross-server Lethal Trifecta attack paths, and return the blast-radius score and risk grade. Optionally enriches servers with live Wellknown registry facts.",
      inputSchema: {
        ...stackInputShape,
        enrichWithWellknown: z
          .boolean()
          .optional()
          .describe("Enrich servers with live Wellknown facts (default true; adds network latency)."),
      },
      annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
    },
    async (args) =>
      runTool("analyze_mcp_stack", async () => {
        const { raw, stackId } = resolveStackInput(args);
        const enrich = args.enrichWithWellknown ?? true;
        const { enrichments: wellknownByServerId, candidateMatches } = enrich
          ? await enrichServersWithWellknown(parseMcpStackConfig(raw).servers)
          : {
              enrichments: new Map<string, WellknownEnrichment>(),
              candidateMatches: new Map<string, WellknownCandidateMatch>(),
            };
        const analysis = analyzeMcpStack(raw, {
          stackId,
          wellknownByServerId,
          wellknownCandidateByServerId: candidateMatches,
        });

        return {
          stackId: analysis.stackId,
          blastRadiusScore: analysis.blastRadiusScore,
          riskGrade: analysis.riskGrade,
          totalAttackPaths: analysis.totalAttackPaths,
          attackPathsTruncated: analysis.attackPathsTruncated,
          servers: analysis.servers,
          attackPaths: analysis.attackPaths,
          minCutCheckpoints: analysis.minCut.checkpoints,
          minCutCertificate: analysis.minCut.certificate ?? null,
          optimalitySummary: buildOptimalitySummary(analysis),
          warnings: analysis.warnings,
          wellknownEnrichment: {
            enrichedServers: wellknownByServerId.size,
            weakCandidateMatches: candidateMatches.size,
            dataSource: !enrich
              ? "disabled"
              : wellknownByServerId.size > 0
                ? "wellknown_live"
                : "local_catalog_fallback",
          },
        };
      })
  );

  server.registerTool(
    "compute_min_cut_policy",
    {
      title: "Compute Min-Cut Human Oversight Policy",
      description:
        "Compute the exact minimum set of human-approval checkpoints that severs 100% of Lethal Trifecta paths, and return an exportable consent policy, a SHA-256 Trust Receipt, and two Claude Code enforcements: static `.claude/settings.json` permissions.ask rules, and a flow-aware runtime guard policy (`.claude/blastradius-guard.json`) for the BlastRadius plugin hook, which asks only when a call would complete a Lethal Trifecta in the current session. Deterministic; makes no network calls.",
      inputSchema: stackInputShape,
      annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
    },
    async (args) =>
      runTool("compute_min_cut_policy", async () => {
        const { raw, stackId } = resolveStackInput(args);
        const analysis = analyzeMcpStack(raw, { stackId });
        const policy = buildHumanOversightPolicy(analysis);
        const trustReceipt = buildTrustReceipt(analysis, policy);

        return {
          stackId: analysis.stackId,
          riskGrade: analysis.riskGrade,
          totalAttackPaths: analysis.totalAttackPaths,
          minCut: analysis.minCut,
          optimalitySummary: buildOptimalitySummary(analysis),
          policy,
          trustReceipt,
          claudeCodePermissions: buildClaudeCodePermissions(analysis),
          claudeCodeRuntimeGuard: buildRuntimeGuardExport(analysis),
        };
      })
  );

  server.registerTool(
    "simulate_blast_radius",
    {
      title: "Simulate Canary Exfiltration (Before vs After)",
      description:
        "Run a Before-vs-After canary-token exfiltration simulation on the stack's top Lethal Trifecta path: once unprotected, once with the Min-Cut gates enforced. Runs inside an ephemeral Sandcovery sandbox when configured (with teardown proof), otherwise an honestly labeled deterministic_fallback.",
      inputSchema: stackInputShape,
      annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: false },
    },
    async (args) =>
      runTool("simulate_blast_radius", async () => {
        const { raw, stackId } = resolveStackInput(args);
        const analysis = analyzeMcpStack(raw, { stackId });
        const receipt = await simulateBlastRadiusCanary(analysis, {
          liveRunGuard: () => tryConsumeLiveSandboxRun(options.clientId ?? "mcp-anonymous"),
        });

        return {
          receipt,
          summary: {
            stackId: analysis.stackId,
            blastRadiusScore: analysis.blastRadiusScore,
            riskGrade: analysis.riskGrade,
            totalAttackPaths: analysis.totalAttackPaths,
            checkpointCount: analysis.minCut.checkpoints.length,
          },
        };
      })
  );

  server.registerTool(
    "find_safer_mcp_alternatives",
    {
      title: "Find Safer MCP Alternatives",
      description:
        "Query the live Wellknown registry (POST /api/v1/resolve) for verified, live, narrower-scope MCP servers that can replace a high-blast-radius server.",
      inputSchema: {
        serverName: z
          .string()
          .trim()
          .min(1)
          .max(100)
          .describe("Name of the flagged MCP server to replace, e.g. \"slack\" or \"filesystem\"."),
        need: z
          .string()
          .trim()
          .min(1)
          .max(200)
          .optional()
          .describe("Optional custom capability need; defaults to a read-only alternative to serverName."),
        limit: z.number().int().min(1).max(8).optional().describe("Max candidates (1-8, default 3)."),
      },
      annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
    },
    async (args) =>
      runTool("find_safer_mcp_alternatives", async () => {
        const need = args.need ?? `read-only safe alternative to ${args.serverName} mcp server`;
        const limit = args.limit ?? 3;
        const resolved = await resolveSaferAlternatives(need, Math.min(8, limit + 1));
        const self = args.serverName.toLowerCase();
        // Never recommend the flagged server as its own replacement, nor one that can run code or
        // orchestrate other tools: that widens the blast radius instead of shrinking it.
        const notSelf = resolved.candidates.filter((c) => c.handle.toLowerCase() !== self);
        const safer = notSelf.filter((c) => !c.capabilities.some((cap) => RISKY_CAPABILITY.test(cap)));
        return {
          forServerName: args.serverName,
          need: resolved.need,
          dataSource: resolved.dataSource,
          candidates: safer.slice(0, limit),
          excludedForCodeExecution: notSelf.length - safer.length,
          note: "Registry suggestions, not yet checked against your stack: re-run analyze_mcp_stack with the swap to confirm it lowers the risk.",
          ...(resolved.error ? { error: resolved.error } : {}),
        };
      })
  );

  server.registerPrompt(
    "audit_mcp_stack",
    {
      title: "Audit my MCP stack",
      description:
        "Walk through a BlastRadius audit of an MCP config: attack paths, Min-Cut gates, and how to enforce them.",
      argsSchema: {
        config: z
          .string()
          .max(MAX_CONFIG_BYTES)
          .optional()
          .describe("mcp.json / claude_desktop_config.json content. Redact env and header values first."),
      },
    },
    ({ config }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              "Audit this MCP stack with the BlastRadius tools.",
              "1. Call analyze_mcp_stack and explain the top Lethal Trifecta path in plain words.",
              "2. Call compute_min_cut_policy and list the human-approval checkpoints and the prompt reduction.",
              "   Quote optimalitySummary verbatim: it is the certificate that no smaller set of gates works.",
              "3. Recommend the flow-aware runtime guard (claudeCodeRuntimeGuard) for Claude Code, or the static permissions.ask rules.",
              "4. For the riskiest gated server, call find_safer_mcp_alternatives.",
              "Quote every provenance field (dataSource, executionMode) exactly as returned.",
              config
                ? `\nStack (rawConfig):\n${config}`
                : `\nNo config was given: use presetId "${PRESET_STACKS[0]!.id}" as a demo stack.`,
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerResource(
    "registry_insights",
    REGISTRY_INSIGHTS_URI,
    {
      title: "Registry reality check: Lethal Trifecta across live MCP servers",
      description:
        "BlastRadius scan of a seeded random sample of live remote MCP servers from the Wellknown registry: single-server trifectas, lethal pairs and 4-server stacks, with evidence, observed and conservative views.",
      mimeType: "application/json",
    },
    async (uri) => ({
      contents: [{ uri: uri.href, mimeType: "application/json", text: JSON.stringify(registryInsights, null, 2) }],
    })
  );

  return server;
}

export const REGISTRY_INSIGHTS_URI = "blastradius://registry-insights";

function buildRuntimeGuardExport(analysis: BlastRadiusAnalysis): Record<string, unknown> {
  return {
    path: RUNTIME_GUARD_POLICY_PATH,
    policy: buildRuntimeGuardPolicy(analysis),
    replay: replayGuardScenarios(analysis),
    install: {
      plugin: GUARD_PLUGIN_INSTALL_CLI,
      pluginInClaudeCode: GUARD_PLUGIN_INSTALL_SLASH,
      thenWritePolicyTo: RUNTIME_GUARD_POLICY_PATH,
      manualHooks: runtimeGuardHooksSettings(),
      manualHookScripts: [
        "plugins/blastradius/hooks/blastradius-guard.mjs",
        "plugins/blastradius/hooks/guard-core.mjs",
      ].map((file) => `https://raw.githubusercontent.com/${GUARD_PLUGIN_MARKETPLACE}/main/${file}`),
    },
    notes: [
      "The flow guard asks only when a call can send data out and this session has already taken in untrusted input and read private data, in any order.",
      "It fails closed: a broken policy asks instead of allowing. Without a policy file it stays silent.",
      "Claude Code's WebFetch and WebSearch count as untrusted input and its Read, Grep and Glob as private data; MCP servers missing from this analysis are treated as untrusted input plus outbound sink.",
      "A tool the analysis cannot place carries every role of its server; only listing calls and tools annotated readOnlyHint carry none.",
    ],
  };
}

/**
 * Public discovery document served on GET /api/mcp (secret-free).
 */
export function buildMcpDiscoveryDocument(endpointUrl: string): Record<string, unknown> {
  return {
    name: MCP_SERVER_NAME,
    version: MCP_SERVER_VERSION,
    description: "Compositional Multi-MCP Attack Simulator & Min-Cut Human Oversight Engine",
    endpoint: endpointUrl,
    transport: {
      type: "streamable-http",
      mode: "stateless",
      method: "POST",
      responseFormat: "application/json",
    },
    tools: MCP_TOOL_NAMES,
    prompts: ["audit_mcp_stack"],
    resources: [REGISTRY_INSIGHTS_URI],
    presets: PRESET_STACKS.map((preset) => ({ id: preset.id, name: preset.name })),
    capabilities: getPublicCapabilities(),
    connectionSnippet: {
      mcpServers: {
        blastradius: { type: "http", url: endpointUrl },
      },
    },
  };
}
