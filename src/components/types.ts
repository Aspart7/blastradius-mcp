import type { SaferAlternativeGroup } from "@/app/api/analyze/route";
import type { NarrativeSummary } from "@/lib/adapters/gemini";
import type { SimulationReceipt } from "@/lib/adapters/sandcovery";
import type { WellknownSearchCandidate, WellknownSearchResponse } from "@/lib/adapters/wellknown";
import type { AdapterCapabilityStatus } from "@/lib/config/env";
import type { TrustReceipt } from "@/lib/engine/receipt";
import type {
  BlastRadiusAnalysis,
  ClassifiedServer,
  HumanOversightPolicy,
  RiskGrade,
  TaintRole,
} from "@/lib/engine/types";

/** Exact JSON shape of a successful `POST /api/analyze` response. */
export interface AnalyzeResponse {
  analysis: BlastRadiusAnalysis;
  policy: HumanOversightPolicy;
  trustReceipt: TrustReceipt;
  narrative: NarrativeSummary | null;
  saferAlternatives: SaferAlternativeGroup[];
  capabilities: AdapterCapabilityStatus;
}

/** Exact JSON shape of a successful `POST /api/simulate` response. */
export interface SimulateResponse {
  receipt: SimulationReceipt;
  summary: {
    stackId: string;
    blastRadiusScore: number;
    riskGrade: RiskGrade;
    totalAttackPaths: number;
    checkpointCount: number;
  };
}

/** Error body shared by the JSON API routes. */
export interface ApiErrorBody {
  error: string;
  details?: unknown;
}

export type GraphMode = "before" | "after";

export type {
  AdapterCapabilityStatus,
  BlastRadiusAnalysis,
  ClassifiedServer,
  NarrativeSummary,
  RiskGrade,
  SaferAlternativeGroup,
  SimulationReceipt,
  TaintRole,
  WellknownSearchCandidate,
  WellknownSearchResponse,
};

/** Reads `{ error }` from a failed API response without trusting its shape. */
export async function readApiError(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as Partial<ApiErrorBody>;
    return typeof body.error === "string" && body.error.length > 0 ? body.error : fallback;
  } catch {
    return fallback;
  }
}
