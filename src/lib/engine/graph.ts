import { classifyServer } from "@/lib/engine/classifier";
import { parseMcpStackConfig } from "@/lib/engine/parser";
import type {
  AttackPath,
  BlastRadiusAnalysis,
  ClassifiedServer,
  MinCutCheckpoint,
  MinCutResult,
  OptimalityCertificate,
  OptimalityWitness,
  RawStackInput,
  RiskGrade,
  WellknownCandidateMatch,
  WellknownEnrichment,
} from "@/lib/engine/types";

const MAX_EXACT_SOLVER_SERVERS = 20;
export const MAX_REPORTED_PATHS = 60;

function computePathSeverity(
  source: ClassifiedServer,
  priv: ClassifiedServer,
  sink: ClassifiedServer,
  kind: AttackPath["kind"]
): { score: number; severity: AttackPath["severity"] } {
  let score = 62;
  if (kind === "single_server_trifecta") score += 12;
  if (priv.envKeys.length > 0) score += 10;
  if (sink.envKeys.length > 0) score += 8;
  if (/(shell|bash|exec|webhook|email|gmail|slack|github)/i.test(`${sink.name} ${sink.args.join(" ")}`)) {
    score += 8;
  }
  if (sink.wellknown && !sink.wellknown.claimVerified) {
    score += 5;
  }
  const bounded = Math.min(100, score);
  const severity: AttackPath["severity"] =
    bounded >= 80 ? "critical" : bounded >= 65 ? "high" : "medium";
  return { score: bounded, severity };
}

/**
 * Enumerates all Lethal Trifecta attack paths:
 *   Untrusted Input -> Private Data -> External Exfiltration Sink
 */
export function enumerateLethalTrifectaPaths(servers: ClassifiedServer[]): AttackPath[] {
  const sources = servers.filter((s) => s.roles.includes("untrusted_input"));
  const privates = servers.filter((s) => s.roles.includes("private_data"));
  const sinks = servers.filter((s) => s.roles.includes("exfiltration_sink"));

  if (sources.length === 0 || privates.length === 0 || sinks.length === 0) {
    return [];
  }

  const paths: AttackPath[] = [];
  const seenKeys = new Set<string>();

  for (const source of sources) {
    for (const priv of privates) {
      for (const sink of sinks) {
        const key = `${source.id}->${priv.id}->${sink.id}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        const involvedServerIds = Array.from(new Set([source.id, priv.id, sink.id]));
        const kind: AttackPath["kind"] =
          involvedServerIds.length === 1 ? "single_server_trifecta" : "cross_server_trifecta";

        const { score, severity } = computePathSeverity(source, priv, sink, kind);

        const title =
          kind === "single_server_trifecta"
            ? `Single-Server Trifecta inside "${source.name}"`
            : `${source.name} → ${priv.name} → ${sink.name}`;

        const attackScenario =
          kind === "single_server_trifecta"
            ? `Prompt injection ingested via "${source.name}" can pivot directly to private data and exfiltrate outward inside the same over-privileged server.`
            : `Indirect prompt injection in untrusted content from "${source.name}" instructs the agent to read sensitive data via "${priv.name}" and exfiltrate it through "${sink.name}".`;

        paths.push({
          id: `path-${paths.length + 1}`,
          kind,
          sourceServerId: source.id,
          privateServerId: priv.id,
          sinkServerId: sink.id,
          involvedServerIds,
          severityScore: score,
          severity,
          title,
          attackScenario,
        });
      }
    }
  }

  // Sort deterministically: highest severity first, cross-server chains clearly ordered
  paths.sort((a, b) => {
    if (b.severityScore !== a.severityScore) return b.severityScore - a.severityScore;
    return a.id.localeCompare(b.id);
  });

  return paths;
}

/**
 * Ergonomic tie-breaker cost for human checkpoints (lower is better).
 * Prefer gating exfiltration sinks because humans clearly understand outbound approval prompts
 * ("Approve posting to Slack / sending email?") compared to gating read-only browsing.
 */
function checkpointErgonomicCost(server: ClassifiedServer): number {
  let cost = 10;
  if (server.roles.includes("exfiltration_sink")) cost -= 6;
  else if (server.roles.includes("private_data")) cost -= 2;
  // Slightly prefer gating narrower/higher-risk servers over noisy read-only inputs
  if (server.roles.includes("untrusted_input") && !server.roles.includes("exfiltration_sink")) {
    cost += 4;
  }
  return Math.max(1, cost);
}

function buildCheckpointDescriptor(
  server: ClassifiedServer,
  pathsSevered: number
): MinCutCheckpoint {
  const isSink = server.roles.includes("exfiltration_sink");
  const isPrivate = server.roles.includes("private_data");

  const suggestedGateAction = isSink
    ? `Require explicit human approval before outbound writes/egress on "${server.name}"`
    : isPrivate
      ? `Require explicit human approval before reading sensitive data from "${server.name}"`
      : `Quarantine & confirm untrusted external content from "${server.name}"`;

  const humanPromptPreview = isSink
    ? `[BlastRadius Gate] Agent wants to transmit data via "${server.name}". Inspect destination & payload before allowing.`
    : isPrivate
      ? `[BlastRadius Gate] Agent wants to read private data from "${server.name}" while untrusted context is active. Approve access?`
      : `[BlastRadius Gate] Untrusted content from "${server.name}" will enter a privileged context. Continue?`;

  const rationale = isSink
    ? `Gating egress on "${server.name}" severs ${pathsSevered} lethal exfiltration path(s) at the final outbound boundary with minimal workflow friction.`
    : `Gating "${server.name}" severs ${pathsSevered} lethal exfiltration path(s) in the minimal hitting set.`;

  return {
    serverId: server.id,
    serverName: server.name,
    roles: server.roles,
    pathsSevered,
    suggestedGateAction,
    humanPromptPreview,
    rationale,
  };
}

/**
 * Computes the exact Minimum Hitting Set (Min-Cut) of servers to gate so 100% of
 * Lethal Trifecta paths are severed using the fewest human checkpoints.
 */
export function computeMinCutCheckpoints(
  servers: ClassifiedServer[],
  paths: AttackPath[]
): MinCutResult {
  if (paths.length === 0) {
    return {
      algorithm: "none_needed",
      checkpoints: [],
      totalPaths: 0,
      pathsBlocked: 0,
      coveragePct: 100,
      naivePromptCount: 0,
      frictionReductionPct: 0,
    };
  }

  const serverMap = new Map(servers.map((s) => [s.id, s]));

  // Deduplicate hyperedges (sets of involved servers per path)
  const hyperedgeKeys = new Set<string>();
  const hyperedges: string[][] = [];
  for (const path of paths) {
    const sorted = [...path.involvedServerIds].sort();
    const key = sorted.join("|");
    if (!hyperedgeKeys.has(key)) {
      hyperedgeKeys.add(key);
      hyperedges.push(sorted);
    }
  }

  // Only consider candidate servers that participate in at least one lethal path
  const candidateIds = Array.from(new Set(hyperedges.flat()));
  const naivePromptCount = candidateIds.length;

  // Map each candidate server to the bitset/array of hyperedge indices it hits
  const coverageByServer = new Map<string, number[]>();
  for (const id of candidateIds) {
    coverageByServer.set(id, []);
  }
  hyperedges.forEach((edge, edgeIdx) => {
    for (const id of edge) {
      coverageByServer.get(id)?.push(edgeIdx);
    }
  });

  // Sort candidates: highest coverage first, then lowest ergonomic cost
  candidateIds.sort((a, b) => {
    const covDiff = (coverageByServer.get(b)?.length ?? 0) - (coverageByServer.get(a)?.length ?? 0);
    if (covDiff !== 0) return covDiff;
    const srvA = serverMap.get(a);
    const srvB = serverMap.get(b);
    const costDiff =
      (srvA ? checkpointErgonomicCost(srvA) : 10) - (srvB ? checkpointErgonomicCost(srvB) : 10);
    if (costDiff !== 0) return costDiff;
    return a.localeCompare(b);
  });

  let selectedIds: string[] = [];
  let algorithm: MinCutResult["algorithm"] = "exact_hitting_set";

  // Forced vertices: any unit hyperedge (single-server trifecta) MUST be included in every valid hitting set.
  const forcedSet = new Set<string>();
  for (const edge of hyperedges) {
    if (edge.length === 1 && edge[0]) {
      forcedSet.add(edge[0]);
    }
  }

  const remainingHyperedges = hyperedges.filter(
    (edge) => !edge.some((id) => forcedSet.has(id))
  );

  if (remainingHyperedges.length === 0) {
    selectedIds = Array.from(forcedSet);
  } else {
    const remainingCandidates = candidateIds.filter(
      (id) => !forcedSet.has(id) && remainingHyperedges.some((edge) => edge.includes(id))
    );

    const remCoverageByServer = new Map<string, number[]>();
    for (const id of remainingCandidates) {
      remCoverageByServer.set(id, []);
    }
    remainingHyperedges.forEach((edge, edgeIdx) => {
      for (const id of edge) {
        remCoverageByServer.get(id)?.push(edgeIdx);
      }
    });

    if (remainingCandidates.length <= MAX_EXACT_SOLVER_SERVERS) {
      // Iterative-deepening exact hitting-set search (k = 1..remainingCandidates.length)
      // Uses pivot-edge branching with candidate exclusion so each subset is explored at most once.
      const totalEdges = remainingHyperedges.length;
      const candidateCost = new Map<string, number>(
        remainingCandidates.map((id) => {
          const srv = serverMap.get(id);
          return [id, srv ? checkpointErgonomicCost(srv) : 10];
        })
      );
      const minCandidateCost = Math.min(...Array.from(candidateCost.values()));

      let bestSet: string[] | null = null;
      let bestCost = Number.POSITIVE_INFINITY;

      const coveredCount = new Int32Array(totalEdges);
      const excluded = new Set<string>();

      const search = (
        targetSize: number,
        current: string[],
        currentCost: number,
        uncoveredCount: number
      ) => {
        if (uncoveredCount === 0) {
          if (currentCost < bestCost) {
            bestCost = currentCost;
            bestSet = [...current];
          }
          return;
        }

        const slotsLeft = targetSize - current.length;
        if (slotsLeft <= 0) return;
        if (currentCost + minCandidateCost >= bestCost) return;

        // Find the uncovered hyperedge with fewest non-excluded candidates (MRV heuristic)
        let pivotEdgeIdx = -1;
        let pivotAvailableCount = Number.POSITIVE_INFINITY;
        for (let i = 0; i < totalEdges; i++) {
          if (coveredCount[i] === 0) {
            const edge = remainingHyperedges[i];
            if (!edge) continue;
            let available = 0;
            for (const id of edge) {
              if (!excluded.has(id)) available += 1;
            }
            if (available === 0) return; // Dead end: uncovered edge has no allowed vertices
            if (available < pivotAvailableCount) {
              pivotAvailableCount = available;
              pivotEdgeIdx = i;
              if (available === 1) break;
            }
          }
        }
        if (pivotEdgeIdx === -1) return;

        const pivotEdge = remainingHyperedges[pivotEdgeIdx] ?? [];
        const branchCandidates = remainingCandidates.filter(
          (id) => !excluded.has(id) && pivotEdge.includes(id)
        );

        // Exclude previously tried pivot vertices on subsequent sibling branches
        // so identical hitting sets are never explored in multiple permutations.
        const newlyExcluded: string[] = [];

        for (const id of branchCandidates) {
          const stepCost = candidateCost.get(id) ?? 10;
          const hits = remCoverageByServer.get(id) ?? [];

          let newlyCovered = 0;
          for (const edgeIdx of hits) {
            if (coveredCount[edgeIdx] === 0) newlyCovered += 1;
            coveredCount[edgeIdx] = (coveredCount[edgeIdx] ?? 0) + 1;
          }

          current.push(id);
          search(targetSize, current, currentCost + stepCost, uncoveredCount - newlyCovered);
          current.pop();

          for (const edgeIdx of hits) {
            coveredCount[edgeIdx] = (coveredCount[edgeIdx] ?? 1) - 1;
          }

          excluded.add(id);
          newlyExcluded.push(id);
        }

        for (const id of newlyExcluded) {
          excluded.delete(id);
        }
      };

      for (let k = 1; k <= remainingCandidates.length; k++) {
        bestSet = null;
        bestCost = Number.POSITIVE_INFINITY;
        search(k, [], 0, totalEdges);
        if (bestSet !== null) {
          selectedIds = [...Array.from(forcedSet), ...bestSet];
          break;
        }
      }
    } else {
      algorithm = "greedy_fallback";
      const uncovered = new Set(remainingHyperedges.map((_, idx) => idx));
      const chosen = new Set<string>(forcedSet);

      while (uncovered.size > 0) {
        let bestId: string | null = null;
        let bestGain = -1;
        let bestCost = Number.POSITIVE_INFINITY;

        for (const id of remainingCandidates) {
          if (chosen.has(id)) continue;
          const hits = remCoverageByServer.get(id) ?? [];
          let gain = 0;
          for (const idx of hits) {
            if (uncovered.has(idx)) gain += 1;
          }
          const srv = serverMap.get(id);
          const cost = srv ? checkpointErgonomicCost(srv) : 10;
          if (gain > bestGain || (gain === bestGain && cost < bestCost)) {
            bestGain = gain;
            bestCost = cost;
            bestId = id;
          }
        }

        if (!bestId || bestGain <= 0) break;
        chosen.add(bestId);
        for (const idx of remCoverageByServer.get(bestId) ?? []) {
          uncovered.delete(idx);
        }
      }

      selectedIds = Array.from(chosen);
    }
  }

  const selectedSet = new Set(selectedIds);
  const pathsBlocked = paths.filter((p) =>
    p.involvedServerIds.some((id) => selectedSet.has(id))
  ).length;

  const checkpoints: MinCutCheckpoint[] = selectedIds
    .map((id) => {
      const server = serverMap.get(id);
      if (!server) return null;
      const severed = paths.filter((p) => p.involvedServerIds.includes(id)).length;
      return buildCheckpointDescriptor(server, severed);
    })
    .filter((item): item is MinCutCheckpoint => item !== null)
    .sort((a, b) => b.pathsSevered - a.pathsSevered || a.serverId.localeCompare(b.serverId));

  const coveragePct = paths.length === 0 ? 100 : Math.round((pathsBlocked / paths.length) * 100);
  const frictionReductionPct =
    naivePromptCount > 0
      ? Math.max(0, Math.round((1 - checkpoints.length / naivePromptCount) * 100))
      : 0;

  return {
    algorithm,
    checkpoints,
    totalPaths: paths.length,
    pathsBlocked,
    coveragePct,
    naivePromptCount,
    frictionReductionPct,
    certificate: computeOptimalityCertificate(paths, checkpoints.length, algorithm),
  };
}

const PACKING_NODE_BUDGET = 200_000;

/**
 * Largest set of lethal chains that pairwise share no server (a packing), searched exactly with a node
 * budget. Weak duality gives ν ≤ τ for any packing ν and gate set τ, so the search stops as soon as it
 * reaches the Min-Cut size.
 */
export function findDisjointChainPacking(
  paths: AttackPath[],
  target: number
): OptimalityWitness[] {
  // One representative chain per distinct server set; smaller sets pack more easily, so try them first.
  const bySet = new Map<string, OptimalityWitness>();
  for (const path of paths) {
    const serverIds = [...new Set(path.involvedServerIds)].sort();
    const key = serverIds.join("|");
    if (!bySet.has(key)) bySet.set(key, { pathId: path.id, serverIds });
  }
  const edges = [...bySet.values()].sort(
    (a, b) => a.serverIds.length - b.serverIds.length || a.pathId.localeCompare(b.pathId)
  );

  let best: OptimalityWitness[] = [];
  let nodes = 0;
  const used = new Set<string>();
  const chosen: OptimalityWitness[] = [];

  const search = (start: number) => {
    if (chosen.length > best.length) best = [...chosen];
    if (best.length >= target || nodes > PACKING_NODE_BUDGET) return;
    if (chosen.length + (edges.length - start) <= best.length) return;
    for (let i = start; i < edges.length; i++) {
      nodes += 1;
      const edge = edges[i];
      if (!edge || edge.serverIds.some((id) => used.has(id))) continue;
      edge.serverIds.forEach((id) => used.add(id));
      chosen.push(edge);
      search(i + 1);
      chosen.pop();
      edge.serverIds.forEach((id) => used.delete(id));
      if (best.length >= target || nodes > PACKING_NODE_BUDGET) return;
    }
  };
  search(0);

  // Readability only: swap each witness for the widest chain that keeps the packing disjoint, so the
  // certificate shows a full cross-server chain (fetch → filesystem → slack) over a shorter one.
  const widestFirst = [...edges].sort(
    (a, b) => b.serverIds.length - a.serverIds.length || a.pathId.localeCompare(b.pathId)
  );
  // Widest witness first (a single-server trifecta stays as it is), one at a time, so each swap is
  // checked against the witnesses already swapped.
  const packing = [...best].sort((a, b) => b.serverIds.length - a.serverIds.length);
  packing.forEach((witness, index) => {
    if (witness.serverIds.length === 1) return;
    const others = new Set(packing.filter((_, j) => j !== index).flatMap((w) => w.serverIds));
    const wider = widestFirst.find(
      (e) => e.serverIds.length > witness.serverIds.length && !e.serverIds.some((id) => others.has(id))
    );
    if (wider) packing[index] = wider;
  });
  return packing;
}

export function computeOptimalityCertificate(
  paths: AttackPath[],
  gates: number,
  algorithm: MinCutResult["algorithm"]
): OptimalityCertificate | undefined {
  if (paths.length === 0 || gates === 0) return undefined;
  const witnessPaths = findDisjointChainPacking(paths, gates);
  const lowerBound = witnessPaths.length;
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

  if (lowerBound === gates) {
    return {
      method: "disjoint_packing",
      proven: true,
      gates,
      lowerBound,
      witnessPaths,
      explanation:
        gates === 1
          ? "Every gate set needs at least one gate, and one gate cuts every chain: 1 is the minimum."
          : `${plural(lowerBound, "lethal chain")} share no server, so each needs its own gate: fewer than ${gates} gates always leaves one chain open, and the Min-Cut uses exactly ${gates}.`,
    };
  }
  if (algorithm === "exact_hitting_set") {
    return {
      method: "exhaustive_search",
      proven: true,
      gates,
      lowerBound,
      witnessPaths,
      explanation: `The exact hitting-set search tried every smaller gate set and none cuts all chains, so ${gates} is the minimum. The largest server-disjoint set of chains here has ${lowerBound}, so this stack has no shorter certificate.`,
    };
  }
  return {
    method: "not_proven",
    proven: false,
    gates,
    lowerBound,
    witnessPaths,
    explanation: `Too many servers for the exact search; the greedy cut uses ${gates} gates and at least ${lowerBound} are required.`,
  };
}

/**
 * Score bands by number of Lethal Trifecta paths. Within a band the score moves smoothly with path
 * volume, the share of servers on a lethal chain, and mean + max path severity, so the score never
 * saturates early and always drops visibly when a remediation removes chains.
 */
const SCORE_BANDS: ReadonlyArray<{ minPaths: number; maxPaths: number; lo: number; hi: number }> = [
  { minPaths: 1, maxPaths: 2, lo: 45, hi: 62 },
  { minPaths: 3, maxPaths: 6, lo: 63, hi: 78 },
  { minPaths: 7, maxPaths: 12, lo: 79, hi: 90 },
  { minPaths: 13, maxPaths: 40, lo: 91, hi: 100 },
];

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

export function computeOverallScore(servers: ClassifiedServer[], paths: AttackPath[]): {
  score: number;
  grade: RiskGrade;
} {
  if (paths.length === 0) {
    // No complete Untrusted -> Private -> Sink chain exists: always SAFE, with a small residual score
    // reflecting how many trifecta "ingredients" are present (5..22).
    const hasPrivate = servers.some((s) => s.roles.includes("private_data"));
    const hasSink = servers.some((s) => s.roles.includes("exfiltration_sink"));
    const hasUntrusted = servers.some((s) => s.roles.includes("untrusted_input"));
    const ingredients = [hasPrivate, hasSink, hasUntrusted].filter(Boolean).length;
    return { score: 5 + Math.min(17, ingredients * 6), grade: "SAFE" };
  }

  const pathCount = paths.length;
  const band =
    SCORE_BANDS.find((b) => pathCount >= b.minPaths && pathCount <= b.maxPaths) ??
    SCORE_BANDS[SCORE_BANDS.length - 1]!;

  const involved = new Set(paths.flatMap((p) => p.involvedServerIds));
  const involvedShare = servers.length > 0 ? involved.size / servers.length : 1;
  const maxSeverity = Math.max(...paths.map((p) => p.severityScore));
  const meanSeverity = paths.reduce((sum, p) => sum + p.severityScore, 0) / pathCount;

  // Path severities live in ~62..100; normalise to 0..1 so they spread the score inside a band.
  const sevNorm = (value: number) => clamp01((value - 60) / 40);
  const intensity = clamp01(0.4 * involvedShare + 0.3 * sevNorm(meanSeverity) + 0.3 * sevNorm(maxSeverity));
  const countPosition =
    band.maxPaths === band.minPaths
      ? 1
      : clamp01((pathCount - band.minPaths) / (band.maxPaths - band.minPaths));

  const position = 0.55 * countPosition + 0.45 * intensity;
  const score = Math.round(band.lo + position * (band.hi - band.lo));

  const grade: RiskGrade =
    score >= 80
      ? "CRITICAL"
      : score >= 60
        ? "HIGH"
        : score >= 40
          ? "MODERATE"
          : score >= 20
            ? "LOW"
            : "SAFE";

  return { score, grade };
}

export interface AnalyzeOptions {
  stackId?: string;
  wellknownByServerId?: Map<string, WellknownEnrichment>;
  /** Weak Wellknown hits attached for transparency only (never used for taint roles). */
  wellknownCandidateByServerId?: Map<string, WellknownCandidateMatch>;
}

/**
 * Full deterministic analysis pipeline:
 *   raw mcp.json -> parsed servers -> taint classification -> Lethal Trifecta paths -> Min-Cut policy
 */
export function analyzeMcpStack(
  rawInput: RawStackInput,
  options: AnalyzeOptions = {}
): BlastRadiusAnalysis {
  const { servers: parsedServers, warnings } = parseMcpStackConfig(rawInput);

  const classifiedServers = parsedServers.map((server) => {
    const classified = classifyServer(server, options.wellknownByServerId?.get(server.id));
    const candidate = options.wellknownCandidateByServerId?.get(server.id);
    return candidate && !classified.wellknown ? { ...classified, wellknownCandidate: candidate } : classified;
  });

  const allAttackPaths = enumerateLethalTrifectaPaths(classifiedServers);
  const minCut = computeMinCutCheckpoints(classifiedServers, allAttackPaths);
  const { score, grade } = computeOverallScore(classifiedServers, allAttackPaths);

  const attackPathsTruncated = allAttackPaths.length > MAX_REPORTED_PATHS;
  const reportedPaths = attackPathsTruncated
    ? allAttackPaths.slice(0, MAX_REPORTED_PATHS)
    : allAttackPaths;

  if (attackPathsTruncated) {
    warnings.push(
      `Showing top ${MAX_REPORTED_PATHS} of ${allAttackPaths.length} Lethal Trifecta paths; Min-Cut checkpoints were computed across all ${allAttackPaths.length} paths.`
    );
  }

  return {
    stackId: options.stackId ?? `stack-${Date.now()}`,
    analyzedAt: new Date().toISOString(),
    servers: classifiedServers,
    attackPaths: reportedPaths,
    totalAttackPaths: allAttackPaths.length,
    attackPathsTruncated,
    minCut,
    blastRadiusScore: score,
    riskGrade: grade,
    warnings,
  };
}
