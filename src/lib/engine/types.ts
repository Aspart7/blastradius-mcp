import { z } from "zod";

export const TAINT_ROLES = [
  "untrusted_input",
  "private_data",
  "exfiltration_sink",
] as const;

export type TaintRole = (typeof TAINT_ROLES)[number];

export type ConfidenceLevel = "high" | "medium" | "inferred";

export type RiskGrade = "SAFE" | "LOW" | "MODERATE" | "HIGH" | "CRITICAL";

export type ServerTransport = "stdio" | "http" | "sse" | "unknown";

export interface RoleEvidence {
  role: TaintRole;
  reason: string;
  signalSource:
    | "server_name"
    | "command_args"
    | "env_key"
    | "declared_tool"
    | "wellknown_capability"
    | "wellknown_observed_tool"
    | "wellknown_oauth_scope"
    | "wellknown_hidden_text";
  confidence: ConfidenceLevel;
}

/** A tool Wellknown observed from the live server's own `tools/list` (annotations are the server's). */
export interface WellknownObservedTool {
  name: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  openWorldHint?: boolean;
}

/** Wellknown's observed tool surface (`GET /api/v1/agents/{handle}/tools`). */
export interface WellknownObservedSurface {
  toolCount: number;
  tools: WellknownObservedTool[];
  /** Wellknown's scan for hidden/invisible text in tool metadata (a tool-poisoning vector). */
  hiddenText: { level: string; total: number; kinds: string[] };
  serverVersion: string | null;
  lastSeenAt: string | null;
}

export interface WellknownEnrichment {
  handle: string;
  name: string;
  status: string;
  claimVerified: boolean;
  primaryEndpointUrl: string | null;
  capabilities: string[];
  observedTools: string[];
  /** Tools the publisher declared in the Wellknown record (`declared.tools`). */
  declaredTools?: string[];
  /** Why this record was trusted to contribute taint roles. */
  matchedBy?: "explicit_handle" | "package_identity" | "endpoint_identity";
  /** Observed tools/list surface, or null when Wellknown has not observed one. */
  observedSurface?: WellknownObservedSurface | null;
  /** OAuth scopes the live endpoint advertised to Wellknown's probes (RFC 9728 metadata). */
  oauthScopes?: string[];
  /** How Wellknown's liveness was measured, e.g. `auth_boundary` (tools hidden behind auth). */
  observationBasis?: string | null;
  /** Wellknown's own note on what it could (not) measure about the tools. */
  observationNote?: string | null;
  dataSource: "wellknown_live" | "local_catalog_fallback";
}

/**
 * A weak Wellknown search hit kept for information only: it never contributes taint roles,
 * because attributing a different server's capabilities would fabricate attack paths.
 */
export interface WellknownCandidateMatch {
  handle: string;
  name: string;
  status: string;
  score: number;
  protocols: string[];
  reason: string;
  dataSource: "wellknown_live";
}

export interface ParsedServerConfig {
  id: string;
  name: string;
  transport: ServerTransport;
  command?: string;
  args: string[];
  url?: string;
  /** Only environment variable key names are kept; values are stripped immediately. */
  envKeys: string[];
  wellknownHandle?: string;
  declaredTools: string[];
  readOnlyHint: boolean;
}

export interface ClassifiedServer extends ParsedServerConfig {
  roles: TaintRole[];
  evidence: RoleEvidence[];
  riskWeight: number;
  wellknown?: WellknownEnrichment;
  /** Informational weak match; did not influence roles. */
  wellknownCandidate?: WellknownCandidateMatch;
}

export interface AttackPath {
  id: string;
  kind: "cross_server_trifecta" | "single_server_trifecta";
  sourceServerId: string;
  privateServerId: string;
  sinkServerId: string;
  involvedServerIds: string[];
  severityScore: number;
  severity: "critical" | "high" | "medium";
  title: string;
  attackScenario: string;
}

export interface MinCutCheckpoint {
  serverId: string;
  serverName: string;
  roles: TaintRole[];
  pathsSevered: number;
  suggestedGateAction: string;
  humanPromptPreview: string;
  rationale: string;
}

export interface MinCutResult {
  algorithm: "exact_hitting_set" | "greedy_fallback" | "none_needed";
  checkpoints: MinCutCheckpoint[];
  totalPaths: number;
  pathsBlocked: number;
  coveragePct: number;
  naivePromptCount: number;
  frictionReductionPct: number;
}

export interface BlastRadiusAnalysis {
  stackId: string;
  analyzedAt: string;
  servers: ClassifiedServer[];
  attackPaths: AttackPath[];
  totalAttackPaths: number;
  attackPathsTruncated: boolean;
  minCut: MinCutResult;
  blastRadiusScore: number;
  riskGrade: RiskGrade;
  warnings: string[];
}

export interface ConsentRule {
  id: string;
  targetServer: string;
  triggerRoles: TaintRole[];
  decision: "require_human_approval";
  scope: "outbound_side_effects_and_egress" | "sensitive_read_access" | "untrusted_context_boundary";
  promptTemplate: string;
  timeoutSeconds: number;
  fallbackOnTimeout: "deny";
  rationale: string;
}

export interface HumanOversightPolicy {
  schemaVersion: "blastradius.policy/v1";
  generatedAt: string;
  stackId: string;
  riskGradeBefore: RiskGrade;
  riskGradeAfter: "SAFE" | "LOW";
  totalLethalPathsBefore: number;
  totalLethalPathsAfter: number;
  frictionReductionPct: number;
  rules: ConsentRule[];
}

export interface RawMcpServerEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  type?: string;
  transport?: string;
  wellknownHandle?: string;
  tools?: string[];
  readOnly?: boolean;
}

export interface RawMcpStackConfig {
  mcpServers: Record<string, RawMcpServerEntry>;
}

export type RawStackInput = string | RawMcpStackConfig | Record<string, unknown>;

export interface PresetStack {
  id: string;
  name: string;
  badge: string;
  description: string;
  expectedOutcome: string;
  config: RawMcpStackConfig;
}

export const AnalyzeStackRequestSchema = z.object({
  stackId: z.string().trim().min(1).max(80).optional(),
  rawConfig: z.union([z.string().max(65536), z.record(z.unknown())]),
  enrichWithWellknown: z.boolean().optional().default(false),
});

export type AnalyzeStackRequest = z.infer<typeof AnalyzeStackRequestSchema>;
