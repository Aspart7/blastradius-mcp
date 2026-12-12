"use client";

import { ArrowLeftRight, CheckCircle2, FileJson, Fingerprint, GitPullRequest, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { buildCiWorkflowYaml, CI_WORKFLOW_PATH } from "@/components/ciWorkflow";
import { buildClaudeCodePermissions } from "@/lib/engine/claudeCode";
import { CopyButton, DownloadButton, Pill, SectionTitle } from "@/components/ui";
import type { AnalyzeResponse, WellknownSearchCandidate } from "@/components/types";

type ExportTab = "policy" | "claude" | "receipt" | "ci";

export function RemediationPanel({
  data,
  swappingKey,
  onSwap,
}: {
  data: AnalyzeResponse;
  swappingKey: string | null;
  onSwap: (forServerName: string, candidate: WellknownSearchCandidate) => void;
}) {
  const [tab, setTab] = useState<ExportTab>("policy");
  const [origin, setOrigin] = useState("https://your-blastradius.vercel.app");
  useEffect(() => {
    setOrigin(window.location.origin);
  }, []);
  const { narrative, saferAlternatives, policy, trustReceipt, analysis } = data;
  // Fail future PRs that score at or above today's level (floor 40 so safe stacks don't fail on noise).
  const ciThreshold = Math.max(40, analysis.blastRadiusScore);
  const ciYaml = tab === "ci" ? buildCiWorkflowYaml(origin, ciThreshold) : "";
  const claudeCode = useMemo(() => buildClaudeCodePermissions(analysis), [analysis]);
  const exportData = tab === "policy" ? policy : tab === "claude" ? claudeCode.settings : trustReceipt;
  const exportText = tab === "ci" ? ciYaml : JSON.stringify(exportData, null, 2);
  const filename =
    tab === "policy"
      ? `blastradius-policy-${analysis.stackId}.json`
      : tab === "claude"
        ? "settings.json"
        : `blastradius-trust-receipt-${analysis.stackId}.json`;
  const tabClass = (active: boolean) =>
    `inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-[12px] font-medium transition ${
      active ? "bg-panel-raised text-ink ring-1 ring-line-strong" : "text-ink-muted hover:text-ink"
    }`;

  return (
    <section className="panel flex flex-col gap-4 p-4">
      <SectionTitle index="C" title="Remediation & Export" />

      <div className="grid gap-4 xl:grid-cols-2">
        <div className="flex flex-col gap-2 rounded-lg border border-line bg-canvas/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="eyebrow !text-ink-muted">Executive brief</p>
            {narrative ? (
              <Pill tone={narrative.mode === "gemini_live" ? "safe" : "neutral"}>
                {narrative.mode === "gemini_live"
                  ? "● gemini_live"
                  : `deterministic_template${narrative.fallbackReason ? ` · ${narrative.fallbackReason}` : ""}`}
              </Pill>
            ) : (
              <Pill>disabled</Pill>
            )}
          </div>
          {narrative ? (
            <>
              <p className="text-[14px] font-semibold leading-snug text-ink">{narrative.headline}</p>
              <p className="text-[12.5px] leading-relaxed text-ink-muted">{narrative.executiveSummary}</p>
              {narrative.reviewerChecklist.length > 0 && (
                <>
                  <p className="eyebrow mt-1">Reviewer checklist</p>
                  <ul className="flex flex-col gap-1.5">
                    {narrative.reviewerChecklist.map((item) => (
                      <li key={item} className="flex gap-2 text-[12.5px] leading-snug text-ink">
                        <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                        {item}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </>
          ) : (
            <p className="text-[12.5px] text-ink-muted">Narrative generation was not requested for this run.</p>
          )}
        </div>

        <div className="flex flex-col gap-2 rounded-lg border border-line bg-canvas/60 p-3">
          <p className="eyebrow !text-ink-muted">Wellknown safer alternatives</p>
          {saferAlternatives.length === 0 ? (
            <p className="text-[12.5px] text-ink-muted">
              No gated or sink servers to replace — this stack has no Min-Cut checkpoints.
            </p>
          ) : (
            <div className="scroll-thin flex max-h-[340px] flex-col gap-3 overflow-y-auto pr-1">
              {saferAlternatives.map((group) => (
                <div key={group.forServerId} className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[12.5px] text-ink">
                      Replace <span className="font-mono text-amber-300">{group.forServerName}</span>
                    </p>
                    <Pill tone={group.dataSource === "wellknown_live" ? "safe" : "gate"}>
                      {group.dataSource === "wellknown_live" ? "● wellknown_live" : "local_catalog_fallback"}
                    </Pill>
                  </div>
                  {group.candidates.length === 0 ? (
                    <p className="font-mono text-[11px] text-ink-faint">
                      {group.dataSource === "wellknown_live"
                        ? "Wellknown returned no live candidates for this need."
                        : "Wellknown unreachable — no candidates shown rather than invented ones."}
                    </p>
                  ) : (
                    group.candidates.map((candidate) => {
                      const key = `${group.forServerName}:${candidate.handle}`;
                      return (
                        <div key={key} className="flex items-start justify-between gap-3 rounded-md border border-line bg-panel px-2.5 py-2">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-[12.5px] font-semibold text-ink">{candidate.name}</span>
                              <Pill tone={candidate.status === "live" ? "safe" : "neutral"}>{candidate.status}</Pill>
                              {candidate.claimVerified && <Pill tone="safe">verified</Pill>}
                            </div>
                            <p className="mt-0.5 font-mono text-[10.5px] text-ink-faint">
                              @{candidate.handle} · score {candidate.score.toFixed(2)}
                            </p>
                            {candidate.summary && (
                              <p className="mt-0.5 line-clamp-2 text-[11.5px] text-ink-muted">{candidate.summary}</p>
                            )}
                          </div>
                          <button
                            type="button"
                            disabled={swappingKey !== null}
                            onClick={() => onSwap(group.forServerName, candidate)}
                            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-safe/50 bg-safe/10 px-2 py-1 font-mono text-[11px] font-semibold text-emerald-300 transition hover:bg-safe/20 disabled:opacity-50"
                          >
                            <ArrowLeftRight className="size-3.5" />
                            {swappingKey === key ? "Swapping…" : "Swap into Stack"}
                          </button>
                        </div>
                      );
                    })
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div role="tablist" aria-label="Export format" className="flex gap-1 rounded-md border border-line bg-canvas p-1">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "policy"}
              onClick={() => setTab("policy")}
              className={tabClass(tab === "policy")}
            >
              <FileJson className="size-3.5" /> Human Oversight Policy JSON
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "claude"}
              onClick={() => setTab("claude")}
              className={tabClass(tab === "claude")}
            >
              <ShieldCheck className="size-3.5" /> Claude Code Enforcement
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "receipt"}
              onClick={() => setTab("receipt")}
              className={tabClass(tab === "receipt")}
            >
              <Fingerprint className="size-3.5" /> SHA-256 Trust Receipt
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "ci"}
              onClick={() => setTab("ci")}
              className={tabClass(tab === "ci")}
            >
              <GitPullRequest className="size-3.5" /> CI Gate (GitHub Action YAML)
            </button>
          </div>
          <div className="flex items-center gap-1.5">
            <CopyButton text={exportText} />
            {tab !== "ci" && <DownloadButton filename={filename} data={exportData} />}
          </div>
        </div>
        {tab === "receipt" && (
          <p className="truncate font-mono text-[11px] text-ink-muted">
            sha256 <span className="text-emerald-400">{trustReceipt.receiptHash}</span>
          </p>
        )}
        {tab === "claude" && (
          <div className="flex flex-col gap-1 font-mono text-[11px] text-ink-muted">
            <p>
              merge into <span className="text-emerald-400">{claudeCode.path}</span> ·{" "}
              {claudeCode.settings.permissions.ask.length} ask rule
              {claudeCode.settings.permissions.ask.length === 1 ? "" : "s"} cut {claudeCode.coverage.pathsCovered}/
              {claudeCode.coverage.lethalPaths} lethal paths
              {claudeCode.ungatedToolsOnGatedServers.length > 0 &&
                ` · ${claudeCode.ungatedToolsOnGatedServers.length} read tools on gated servers stay prompt-free`}
            </p>
            {claudeCode.gates.length > 0 && (
              <ul className="flex flex-wrap gap-1.5">
                {claudeCode.gates.map((gate) => (
                  <li key={gate.rule} title={gate.reason} className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                    ask · {gate.tool ?? `${gate.serverName} (all tools)`}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {tab === "ci" && (
          <p className="font-mono text-[11px] text-ink-muted">
            save as <span className="text-emerald-400">{CI_WORKFLOW_PATH}</span> · fails PRs whose MCP stack scores ≥{" "}
            {ciThreshold} · env values are redacted with jq before upload
          </p>
        )}
        <pre className="scroll-thin max-h-72 overflow-auto rounded-lg border border-line bg-[#04060a] p-3 font-mono text-[11.5px] leading-relaxed text-ink-muted">
          {exportText}
        </pre>
      </div>
    </section>
  );
}
