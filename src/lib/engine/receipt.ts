import crypto from "node:crypto";
import type { BlastRadiusAnalysis, HumanOversightPolicy, RiskGrade } from "@/lib/engine/types";

export interface TrustReceipt {
  receiptHash: string;
  algorithm: "sha256";
  generatedAt: string;
  stackId: string;
  riskGradeBefore: RiskGrade;
  riskGradeAfter: "SAFE" | "LOW";
  blastRadiusScore: number;
  totalAttackPaths: number;
  pathsBlocked: number;
  checkpointServers: string[];
}

/**
 * Computes a deterministic SHA-256 Trust Receipt over the canonical analysis and policy fields.
 */
export function buildTrustReceipt(
  analysis: BlastRadiusAnalysis,
  policy: HumanOversightPolicy
): TrustReceipt {
  const checkpointServers = [...analysis.minCut.checkpoints]
    .map((cp) => cp.serverId)
    .sort((a, b) => a.localeCompare(b));

  const canonicalPayload = {
    schemaVersion: policy.schemaVersion,
    stackId: analysis.stackId,
    riskGradeBefore: policy.riskGradeBefore,
    riskGradeAfter: policy.riskGradeAfter,
    blastRadiusScore: analysis.blastRadiusScore,
    totalAttackPaths: analysis.totalAttackPaths,
    pathsBlocked: analysis.minCut.pathsBlocked,
    checkpointServers,
    serverIds: [...analysis.servers].map((s) => s.id).sort((a, b) => a.localeCompare(b)),
  };

  const receiptHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(canonicalPayload))
    .digest("hex");

  return {
    receiptHash,
    algorithm: "sha256",
    generatedAt: policy.generatedAt,
    stackId: analysis.stackId,
    riskGradeBefore: policy.riskGradeBefore,
    riskGradeAfter: policy.riskGradeAfter,
    blastRadiusScore: analysis.blastRadiusScore,
    totalAttackPaths: analysis.totalAttackPaths,
    pathsBlocked: analysis.minCut.pathsBlocked,
    checkpointServers,
  };
}
