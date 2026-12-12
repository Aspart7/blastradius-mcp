import { classifyServer } from "@/lib/engine/classifier";
import type { ParsedServerConfig, RoleEvidence, TaintRole, WellknownEnrichment } from "@/lib/engine/types";

/**
 * Registry-wide Lethal Trifecta statistics over a sample of live MCP servers from Wellknown.
 * Three views are kept apart on purpose:
 * - `conservative`: the production classifier as-is, including its fail-safe default that treats a
 *   remote endpoint with no other signal as untrusted input + sink. Right for gating a user's own
 *   stack, too pessimistic for population statistics.
 * - `evidence`: every role backed by a concrete signal (name/URL, Wellknown capability, observed
 *   facts) — the fail-safe default is dropped. This is the headline view.
 * - `observed`: only facts Wellknown observed on the live server (tools/list, OAuth scopes,
 *   hidden-text scan) — no inference from names or category labels. A lower bound.
 */

const OBSERVED_SOURCES = new Set<RoleEvidence["signalSource"]>([
  "wellknown_observed_tool",
  "wellknown_oauth_scope",
  "wellknown_hidden_text",
]);

export interface RegistryScanEntry {
  handle: string;
  name: string;
  /** Production classifier roles, including the fail-safe remote-endpoint default. */
  roles: TaintRole[];
  /** Roles backed by a concrete signal (drops `confidence: "inferred"` defaults). */
  evidenceRoles: TaintRole[];
  observedRoles: TaintRole[];
  toolCount: number;
  /** True when Wellknown saw the tools/list (not hidden behind an auth boundary). */
  toolsObservable: boolean;
  readOnlyAnnotatedTools: number;
  destructiveAnnotatedTools: number;
  hiddenTextFindings: number;
  oauthScopes: string[];
  capabilities: string[];
}

export function classifyRegistryRecord(enrichment: WellknownEnrichment): RegistryScanEntry {
  const server: ParsedServerConfig = {
    id: enrichment.handle,
    name: enrichment.handle,
    transport: "http",
    args: [],
    url: enrichment.primaryEndpointUrl ?? undefined,
    envKeys: [],
    wellknownHandle: enrichment.handle,
    declaredTools: [],
    readOnlyHint: false,
  };
  const classified = classifyServer(server, enrichment);
  const rolesOf = (keep: (e: RoleEvidence) => boolean) =>
    [...new Set(classified.evidence.filter(keep).map((e) => e.role))].sort();
  const observedRoles = rolesOf((e) => OBSERVED_SOURCES.has(e.signalSource));
  const evidenceRoles = rolesOf((e) => e.confidence !== "inferred");
  const tools = enrichment.observedSurface?.tools ?? [];
  return {
    handle: enrichment.handle,
    name: enrichment.name,
    roles: [...classified.roles].sort(),
    evidenceRoles,
    observedRoles,
    toolCount: enrichment.observedSurface?.toolCount ?? enrichment.observedTools.length,
    toolsObservable: (enrichment.observedSurface?.tools.length ?? 0) > 0 || enrichment.observedTools.length > 0,
    readOnlyAnnotatedTools: tools.filter((t) => t.readOnlyHint === true).length,
    destructiveAnnotatedTools: tools.filter((t) => t.destructiveHint === true).length,
    hiddenTextFindings: enrichment.observedSurface?.hiddenText.total ?? 0,
    oauthScopes: enrichment.oauthScopes ?? [],
    capabilities: enrichment.capabilities,
  };
}

const ALL_ROLES: TaintRole[] = ["untrusted_input", "private_data", "exfiltration_sink"];

function mask(roles: TaintRole[]): number {
  return roles.reduce((m, r) => m | (1 << ALL_ROLES.indexOf(r)), 0);
}

const FULL = 0b111;

/** Deterministic PRNG so published numbers are reproducible from the same sample. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface RoleView {
  /** Share of servers carrying each role. */
  roleShare: Record<TaintRole, number>;
  /** Share of servers that are a Lethal Trifecta on their own. */
  singleServerTrifecta: number;
  /** Share of servers with at least one role (i.e. contribute to some path). */
  anyRole: number;
  /** Share of distinct server pairs whose combined roles complete the trifecta. */
  lethalPairs: number;
  /** Lethal pairs in which neither server is a trifecta alone: risk that exists only in composition. */
  compositionOnlyPairs: number;
  /** Monte Carlo: share of random 4-server stacks that contain at least one lethal path. */
  lethalFourServerStacks: number;
}

export function computeRoleView(entries: Array<{ roles: TaintRole[] }>, seed = 48, samples = 20000): RoleView {
  const masks = entries.map((e) => mask(e.roles));
  const n = masks.length;
  const share = (pred: (m: number) => boolean) => (n === 0 ? 0 : masks.filter(pred).length / n);

  let pairs = 0;
  let lethal = 0;
  let compositionOnly = 0;
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      pairs += 1;
      const a = masks[i]!;
      const b = masks[j]!;
      if ((a | b) === FULL) {
        lethal += 1;
        if (a !== FULL && b !== FULL) compositionOnly += 1;
      }
    }
  }

  let lethalStacks = 0;
  if (n >= 4) {
    const rand = mulberry32(seed);
    for (let s = 0; s < samples; s++) {
      const picked = new Set<number>();
      while (picked.size < 4) picked.add(Math.floor(rand() * n));
      let m = 0;
      picked.forEach((idx) => (m |= masks[idx]!));
      if (m === FULL) lethalStacks += 1;
    }
  }

  return {
    roleShare: {
      untrusted_input: share((m) => (m & 1) !== 0),
      private_data: share((m) => (m & 2) !== 0),
      exfiltration_sink: share((m) => (m & 4) !== 0),
    },
    singleServerTrifecta: share((m) => m === FULL),
    anyRole: share((m) => m !== 0),
    lethalPairs: pairs === 0 ? 0 : lethal / pairs,
    compositionOnlyPairs: pairs === 0 ? 0 : compositionOnly / pairs,
    lethalFourServerStacks: n >= 4 ? lethalStacks / samples : 0,
  };
}

export interface RegistryInsights {
  schemaVersion: "blastradius.registry-insights/v2";
  generatedAt: string;
  source: {
    registry: "https://wellknown.network";
    query: string;
    populationSize: number;
    sampleSize: number;
    sampling: string;
  };
  conservative: RoleView;
  evidence: RoleView;
  observed: RoleView & { serversWithObservedEvidence: number };
  surface: {
    toolsObservable: number;
    authBoundaryOrUnobserved: number;
    medianToolCount: number;
    serversWithHiddenText: number;
    serversWithWriteScope: number;
    serversWithDestructiveTool: number;
    serversAllToolsReadOnly: number;
  };
  examples: {
    singleServerTrifecta: string[];
    hiddenText: string[];
  };
  caveats: string[];
}

export function summarizeRegistryScan(
  entries: RegistryScanEntry[],
  source: Omit<RegistryInsights["source"], "registry" | "sampleSize">,
  generatedAt: string
): RegistryInsights {
  const n = entries.length;
  const pct = (count: number) => (n === 0 ? 0 : count / n);
  const observable = entries.filter((e) => e.toolsObservable);
  const toolCounts = observable.map((e) => e.toolCount).sort((a, b) => a - b);
  const median = toolCounts.length === 0 ? 0 : toolCounts[Math.floor(toolCounts.length / 2)]!;
  const writeScope = entries.filter((e) =>
    e.oauthScopes.some((s) => /(write|post|send|publish|create|delete|admin|manage|modify|update|upload|full_access|^repo$)/i.test(s))
  );

  return {
    schemaVersion: "blastradius.registry-insights/v2",
    generatedAt,
    source: { registry: "https://wellknown.network", sampleSize: n, ...source },
    conservative: computeRoleView(entries),
    evidence: computeRoleView(entries.map((e) => ({ roles: e.evidenceRoles }))),
    observed: {
      ...computeRoleView(entries.map((e) => ({ roles: e.observedRoles }))),
      serversWithObservedEvidence: pct(entries.filter((e) => e.observedRoles.length > 0).length),
    },
    surface: {
      toolsObservable: pct(observable.length),
      authBoundaryOrUnobserved: pct(n - observable.length),
      medianToolCount: median,
      serversWithHiddenText: pct(entries.filter((e) => e.hiddenTextFindings > 0).length),
      serversWithWriteScope: pct(writeScope.length),
      serversWithDestructiveTool: pct(entries.filter((e) => e.destructiveAnnotatedTools > 0).length),
      serversAllToolsReadOnly: pct(
        observable.filter((e) => e.toolCount > 0 && e.readOnlyAnnotatedTools === e.toolCount).length
      ),
    },
    examples: {
      singleServerTrifecta: entries.filter((e) => e.evidenceRoles.length === 3).slice(0, 8).map((e) => e.handle),
      hiddenText: entries.filter((e) => e.hiddenTextFindings > 0).slice(0, 8).map((e) => e.handle),
    },
    caveats: [
      "Roles are a static capability analysis of registry metadata, not an exploit test of each server.",
      "The headline `evidence` view counts only roles backed by a concrete signal; `conservative` adds the product's fail-safe default for remote endpoints with no signal and is an upper bound, `observed` is a lower bound.",
      "The `observed` view uses only facts Wellknown observed on the live endpoint; servers behind an auth boundary contribute only their advertised OAuth scopes there.",
      "Pair and 4-server statistics assume servers are combined at random; real stacks are not random.",
    ],
  };
}
