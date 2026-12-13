import { swapServerWithAlternative } from "@/components/stackEditing";
import { fetchWellknownAgentEnrichment, type WellknownSearchCandidate } from "@/lib/adapters/wellknown";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { parseMcpStackConfig } from "@/lib/engine/parser";
import type {
  BlastRadiusAnalysis,
  RawStackInput,
  WellknownCandidateMatch,
  WellknownEnrichment,
} from "@/lib/engine/types";

/** What swapping one server for a candidate does to the whole stack, measured by re-analysis. */
export interface AlternativeImpact {
  attackPathsBefore: number;
  attackPathsAfter: number;
  scoreBefore: number;
  scoreAfter: number;
}

export type VerifiedSaferCandidate = WellknownSearchCandidate & { impact: AlternativeImpact };

/** Registry capabilities that hand an agent more power than any single-purpose server it replaces. */
export const RISKY_CAPABILITY = /^(?:code\.execution|automation\.orchestration)(?:$|\.)/i;
const WRITE_SCOPE = /(?:write|admin|delete|manage|send|post)/i;

/** True when the record says the server can run code, orchestrate, or holds write-level OAuth scopes. */
export function addsRiskyPowers(enrichment: Pick<WellknownEnrichment, "capabilities" | "oauthScopes">): boolean {
  return (
    enrichment.capabilities.some((cap) => RISKY_CAPABILITY.test(cap)) ||
    (enrichment.oauthScopes ?? []).some((scope) => WRITE_SCOPE.test(scope))
  );
}

/**
 * A candidate is offered only if the swap makes the stack strictly safer: fewer lethal paths, or as
 * many paths with a lower score and no new code-execution or write powers.
 */
export function lowersRisk(impact: AlternativeImpact, added: Pick<WellknownEnrichment, "capabilities" | "oauthScopes">): boolean {
  if (impact.attackPathsAfter !== impact.attackPathsBefore) {
    return impact.attackPathsAfter < impact.attackPathsBefore;
  }
  return impact.scoreAfter < impact.scoreBefore && !addsRiskyPowers(added);
}

export interface VerifyAlternativesInput {
  rawConfig: RawStackInput;
  base: BlastRadiusAnalysis;
  targetName: string;
  candidates: WellknownSearchCandidate[];
  /** The Wellknown facts the base analysis used, keyed by server id. */
  enrichments: Map<string, WellknownEnrichment>;
  candidateMatches: Map<string, WellknownCandidateMatch>;
  /** Injected in tests; defaults to the cached live Wellknown lookup. */
  fetchEnrichment?: (handle: string) => Promise<WellknownEnrichment | null>;
}

/**
 * Re-analyzes the stack once per candidate, exactly as "Swap into Stack" would, with the candidate
 * classified from its own live Wellknown record (no read-only claim added). Candidates whose record
 * cannot be fetched are dropped: an unverified replacement is never recommended.
 */
export async function verifySaferAlternatives(input: VerifyAlternativesInput): Promise<VerifiedSaferCandidate[]> {
  const { base, targetName, enrichments, candidateMatches } = input;
  const fetchEnrichment = input.fetchEnrichment ?? fetchWellknownAgentEnrichment;
  const text = typeof input.rawConfig === "string" ? input.rawConfig : JSON.stringify(input.rawConfig);
  const target = base.servers.find((s) => s.name.trim() === targetName.trim());

  const checked = await Promise.all(
    input.candidates.map(async (candidate): Promise<VerifiedSaferCandidate | null> => {
      const swapped = swapServerWithAlternative(text, targetName, {
        handle: candidate.handle,
        primaryEndpointUrl: candidate.primaryEndpointUrl,
      });
      if (!swapped.ok) return null;
      const enrichment = await fetchEnrichment(candidate.handle);
      if (!enrichment) return null;

      try {
        const added = parseMcpStackConfig(swapped.text).servers.find((s) => s.name === swapped.key);
        if (!added) return null;
        const nextEnrichments = new Map(enrichments);
        const nextMatches = new Map(candidateMatches);
        if (target) {
          nextEnrichments.delete(target.id);
          nextMatches.delete(target.id);
        }
        nextEnrichments.set(added.id, { ...enrichment, matchedBy: "explicit_handle" });
        const after = analyzeMcpStack(swapped.text, {
          wellknownByServerId: nextEnrichments,
          wellknownCandidateByServerId: nextMatches,
        });
        const impact: AlternativeImpact = {
          attackPathsBefore: base.totalAttackPaths,
          attackPathsAfter: after.totalAttackPaths,
          scoreBefore: base.blastRadiusScore,
          scoreAfter: after.blastRadiusScore,
        };
        return lowersRisk(impact, enrichment) ? { ...candidate, impact } : null;
      } catch {
        return null;
      }
    })
  );

  return checked
    .filter((c): c is VerifiedSaferCandidate => c !== null)
    .sort(
      (a, b) =>
        a.impact.attackPathsAfter - b.impact.attackPathsAfter || a.impact.scoreAfter - b.impact.scoreAfter
    );
}
