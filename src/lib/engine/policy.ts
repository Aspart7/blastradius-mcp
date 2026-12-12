import type {
  BlastRadiusAnalysis,
  ConsentRule,
  HumanOversightPolicy,
} from "@/lib/engine/types";

/**
 * Builds an exportable, minimal Human Oversight Policy (Area 04: Consent & Trust)
 * derived directly from the exact Min-Cut checkpoints.
 */
export function buildHumanOversightPolicy(analysis: BlastRadiusAnalysis): HumanOversightPolicy {
  const rules: ConsentRule[] = analysis.minCut.checkpoints.map((cp, index) => {
    const scope: ConsentRule["scope"] = cp.roles.includes("exfiltration_sink")
      ? "outbound_side_effects_and_egress"
      : cp.roles.includes("private_data")
        ? "sensitive_read_access"
        : "untrusted_context_boundary";

    return {
      id: `gate-${index + 1}-${cp.serverId}`,
      targetServer: cp.serverName,
      triggerRoles: cp.roles,
      decision: "require_human_approval",
      scope,
      promptTemplate: cp.humanPromptPreview,
      timeoutSeconds: 60,
      fallbackOnTimeout: "deny",
      rationale: cp.rationale,
    };
  });

  const pathsRemaining = Math.max(0, analysis.minCut.totalPaths - analysis.minCut.pathsBlocked);

  return {
    schemaVersion: "blastradius.policy/v1",
    generatedAt: new Date().toISOString(),
    stackId: analysis.stackId,
    riskGradeBefore: analysis.riskGrade,
    riskGradeAfter: pathsRemaining === 0 ? "SAFE" : "LOW",
    totalLethalPathsBefore: analysis.minCut.totalPaths,
    totalLethalPathsAfter: pathsRemaining,
    frictionReductionPct: analysis.minCut.frictionReductionPct,
    rules,
  };
}
