"use client";

import { Activity, ArrowLeftRight, CheckCircle2, FileJson, Fingerprint, GitPullRequest, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { buildCiWorkflowYaml, CI_WORKFLOW_PATH } from "@/components/ciWorkflow";
import { buildClaudeCodePermissions } from "@/lib/engine/claudeCode";
import {
  buildRuntimeGuardPolicy,
  callLabel,
  GUARD_PLUGIN_INSTALL_CLI,
  GUARD_PLUGIN_INSTALL_SLASH,
  replayGuardScenarios,
  RUNTIME_GUARD_POLICY_PATH,
  type GuardReplay,
} from "@/lib/engine/runtimeGuard";
import { CopyButton, DownloadButton, Pill, SectionTitle } from "@/components/ui";
import type { AnalyzeResponse, WellknownSearchCandidate } from "@/components/types";

type ExportTab = "guard" | "policy" | "claude" | "receipt" | "ci";


function GuardReplayTable({ replay }: { replay: GuardReplay }) {
  const { totals } = replay;
  return (
    <div className="surface-well flex flex-col gap-2 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[13px] font-medium text-ink">
          Session replay <span className="font-normal text-ink-faint">(the same guard code the hook runs)</span>
        </p>
        <Pill tone={totals.attacksCaught === totals.attacks ? "safe" : "leak"}>
          attack caught {totals.attacksCaught}/{totals.attacks}
        </Pill>
      </div>
      <div className="scroll-thin overflow-x-auto">
      <table className="w-full min-w-[420px] border-collapse text-left text-[12px] tabular-nums">
        <thead>
          <tr className="text-[11.5px] text-ink-faint">
            <th className="py-1 pr-2 font-medium">Session</th>
            <th className="py-1 pr-2 font-medium">Tool calls</th>
            <th className="py-1 pr-2 text-right font-medium whitespace-nowrap">Static ask</th>
            <th className="py-1 text-right font-medium whitespace-nowrap">Flow guard</th>
          </tr>
        </thead>
        <tbody>
          {replay.scenarios.map((s) => (
            <tr key={s.id} className="border-t border-line align-top">
              <td className="py-1.5 pr-2 text-ink">{s.label}</td>
              <td translate="no" className="py-1.5 pr-2 font-mono text-[11.5px] text-ink-muted">
                {s.calls.map((call, i) => (
                  <span key={`${call}-${i}`} className={s.promptedCalls.includes(call) ? "text-amber-300" : undefined}>
                    {i > 0 && " → "}
                    {callLabel(call)}
                  </span>
                ))}
              </td>
              <td className="py-1.5 pr-2 text-right tabular-nums text-ink-muted">{s.staticPrompts}</td>
              <td
                className={`py-1.5 text-right font-semibold tabular-nums ${s.flowPrompts > 0 ? "text-amber-300" : "text-emerald-400"}`}
              >
                {s.flowPrompts}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      <p className="text-[12px] leading-snug text-ink-muted">
        Static rules prompt <span className="text-ink">{totals.staticPrompts}×</span> across these sessions; the flow
        guard prompts <span className="text-amber-300">{totals.flowPrompts}×</span>, only where untrusted input and
        private data are already in the session and the call can send data out.
      </p>
    </div>
  );
}

export function RemediationPanel({
  data,
  swappingKey,
  onSwap,
}: {
  data: AnalyzeResponse;
  swappingKey: string | null;
  onSwap: (forServerName: string, candidate: WellknownSearchCandidate) => void;
}) {
  const [tab, setTab] = useState<ExportTab>("guard");
  const [origin, setOrigin] = useState("https://your-blastradius.vercel.app");
  useEffect(() => {
    setOrigin(window.location.origin);
  }, []);
  const { narrative, saferAlternatives, policy, trustReceipt, analysis } = data;
  // Fail future PRs that score at or above today's level (floor 40 so safe stacks don't fail on noise).
  const ciThreshold = Math.max(40, analysis.blastRadiusScore);
  const ciYaml = tab === "ci" ? buildCiWorkflowYaml(origin, ciThreshold) : "";
  const claudeCode = useMemo(() => buildClaudeCodePermissions(analysis), [analysis]);
  const guardPolicy = useMemo(() => buildRuntimeGuardPolicy(analysis), [analysis]);
  const guardReplay = useMemo(() => replayGuardScenarios(analysis), [analysis]);
  const exportData =
    tab === "guard"
      ? guardPolicy
      : tab === "policy"
        ? policy
        : tab === "claude"
          ? claudeCode.settings
          : trustReceipt;
  const exportText = tab === "ci" ? ciYaml : JSON.stringify(exportData, null, 2);
  const filename =
    tab === "ci"
      ? "blastradius-mcp-gate.yml"
      : tab === "guard"
      ? "blastradius-guard.json"
      : tab === "policy"
        ? `blastradius-policy-${analysis.stackId}.json`
        : tab === "claude"
          ? "settings.json"
          : `blastradius-trust-receipt-${analysis.stackId}.json`;
  const tabClass = (active: boolean) =>
    `inline-flex items-center gap-1.5 whitespace-nowrap rounded-[7px] px-2.5 py-1.5 text-[12.5px] font-medium transition-colors ${
      active
        ? "bg-panel-raised text-ink shadow-[inset_0_0_0_1px_rgba(255,255,255,0.12),inset_0_1px_0_rgba(255,255,255,0.07)]"
        : "text-ink-muted hover:bg-white/[0.03] hover:text-ink"
    }`;

  return (
    <section aria-labelledby="remediation-title" className="surface-stage flex min-w-0 flex-col gap-4 p-3.5">
      <SectionTitle
        id="remediation-title"
        title="Remediation & export"
        description="What a reviewer reads, what to swap, and the policy to install."
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="surface-well flex min-w-0 flex-col gap-2 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[13px] font-medium text-ink">Executive brief</p>
            {narrative ? (
              <Pill tone={narrative.mode === "gemini_live" ? "safe" : "neutral"}>
                {narrative.mode === "gemini_live"
                  ? `● gemini_live${narrative.model ? ` · ${narrative.model}` : ""}`
                  : `deterministic_template${narrative.fallbackReason ? ` · ${narrative.fallbackReason}` : ""}`}
              </Pill>
            ) : (
              <Pill>disabled</Pill>
            )}
          </div>
          {narrative ? (
            <>
              <p className="text-[15px] leading-snug font-semibold text-balance text-ink">{narrative.headline}</p>
              <p className="max-w-[72ch] text-[13px] leading-relaxed text-ink-muted">{narrative.executiveSummary}</p>
              {narrative.reviewerChecklist.length > 0 && (
                <>
                  <p className="mt-1 text-[12.5px] font-medium text-ink">Reviewer checklist</p>
                  <ul className="flex flex-col gap-1.5">
                    {narrative.reviewerChecklist.map((item) => (
                      <li key={item} className="flex gap-2 text-[13px] leading-snug text-ink">
                        <CheckCircle2 aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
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

        <div className="surface-well flex min-w-0 flex-col gap-2 p-3.5">
          <p className="text-[13px] font-medium text-ink">
            Wellknown safer alternatives <span className="font-normal text-ink-faint">(verified by re-analysis)</span>
          </p>
          {saferAlternatives.length === 0 ? (
            <p className="text-[12.5px] text-ink-muted">
              No gated or sink servers to replace — this stack has no Min-Cut checkpoints.
            </p>
          ) : (
            <div className="scroll-thin flex max-h-[340px] flex-col gap-3 overflow-y-auto pr-1">
              {saferAlternatives.map((group) => (
                <div key={group.forServerId} className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[13px] text-ink">
                      Replace{" "}
                      <span translate="no" className="font-mono text-[12px] text-amber-300">
                        {group.forServerName}
                      </span>
                    </p>
                    <Pill tone={group.dataSource === "wellknown_live" ? "safe" : "gate"}>
                      {group.dataSource === "wellknown_live" ? "● wellknown_live" : "local_catalog_fallback"}
                    </Pill>
                  </div>
                  {group.candidates.length === 0 ? (
                    <p className="text-[12px] leading-snug text-ink-faint">
                      {group.dataSource === "wellknown_live"
                        ? `No verified lower-risk replacement found in Wellknown for this server${
                            group.checkedCount > 0
                              ? ` (${group.checkedCount} suggestion${group.checkedCount === 1 ? "" : "s"} re-analyzed, none lowered the risk)`
                              : ""
                          }. Keep the gate.`
                        : "Wellknown unreachable, so no candidates are shown rather than invented ones."}
                    </p>
                  ) : (
                    group.candidates.map((candidate) => {
                      const key = `${group.forServerName}:${candidate.handle}`;
                      const { impact } = candidate;
                      return (
                        <div
                          key={key}
                          className="relative flex flex-wrap items-start justify-between gap-3 overflow-hidden rounded-lg border border-line bg-panel py-2 pr-2.5 pl-3 sm:flex-nowrap"
                        >
                          <span aria-hidden="true" className="absolute top-2 bottom-2 left-0 w-[2px] rounded-r-full bg-safe/70" />
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span translate="no" className="truncate text-[13px] font-semibold text-ink">
                                {candidate.name}
                              </span>
                              <Pill tone={candidate.status === "live" ? "safe" : "neutral"}>{candidate.status}</Pill>
                              {candidate.claimVerified && <Pill tone="safe">verified</Pill>}
                            </div>
                            <p translate="no" className="mt-0.5 font-mono text-[10.5px] break-all text-ink-faint">
                              @{candidate.handle} · score {candidate.score.toFixed(2)}
                            </p>
                            <p className="mt-1 inline-flex items-center gap-1.5 rounded-[5px] border border-safe/30 bg-safe/10 px-1.5 py-px text-[12px] font-medium text-emerald-300 tabular-nums">
                              paths {impact.attackPathsBefore} → {impact.attackPathsAfter} · risk {impact.scoreBefore} →{" "}
                              {impact.scoreAfter}
                            </p>
                            {candidate.summary && (
                              <p className="mt-1 line-clamp-2 text-[12px] leading-snug text-ink-muted">{candidate.summary}</p>
                            )}
                          </div>
                          <button
                            type="button"
                            disabled={swappingKey !== null}
                            onClick={() => onSwap(group.forServerName, candidate)}
                            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-safe/50 bg-safe/10 px-2.5 py-1 text-[12px] font-semibold text-emerald-200 transition-colors hover:bg-safe/20 disabled:opacity-50"
                          >
                            <ArrowLeftRight aria-hidden="true" className="size-3.5" />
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
          <div
            role="tablist"
            aria-label="Export format"
            className="scroll-thin flex max-w-full gap-1 overflow-x-auto rounded-[10px] border border-line bg-rail p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab === "guard"}
              onClick={() => setTab("guard")}
              className={tabClass(tab === "guard")}
            >
              <Activity aria-hidden="true" className="size-3.5" /> Runtime Flow Guard
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "policy"}
              onClick={() => setTab("policy")}
              className={tabClass(tab === "policy")}
            >
              <FileJson aria-hidden="true" className="size-3.5" /> Human Oversight Policy JSON
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "claude"}
              onClick={() => setTab("claude")}
              className={tabClass(tab === "claude")}
            >
              <ShieldCheck aria-hidden="true" className="size-3.5" /> Claude Code Enforcement
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "receipt"}
              onClick={() => setTab("receipt")}
              className={tabClass(tab === "receipt")}
            >
              <Fingerprint aria-hidden="true" className="size-3.5" /> SHA-256 Trust Receipt
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "ci"}
              onClick={() => setTab("ci")}
              className={tabClass(tab === "ci")}
            >
              <GitPullRequest aria-hidden="true" className="size-3.5" /> CI Gate (GitHub Action YAML)
            </button>
          </div>
          <div className="flex items-center gap-1.5">
            <CopyButton text={exportText} />
            {tab === "ci" ? (
              <DownloadButton filename={filename} text={ciYaml} />
            ) : (
              <DownloadButton filename={filename} data={exportData} />
            )}
          </div>
        </div>
        {tab === "guard" && (
          <div className="flex flex-col gap-2">
            <p className="max-w-[80ch] text-[13px] leading-snug text-ink-muted">
              A Claude Code hook that tracks what each session has touched. It asks a human only when a call can send
              data out <span className="text-ink">and</span> the session already holds untrusted input and private data,
              and it tells you which calls brought them in. It fails closed if the policy is broken.
            </p>
            {guardReplay ? (
              <GuardReplayTable replay={guardReplay} />
            ) : (
              <p className="text-[12.5px] text-emerald-400">
                No lethal path to replay: the guard would never prompt on this stack.
              </p>
            )}
            <ol className="flex min-w-0 flex-col gap-1.5 text-[12.5px] text-ink-muted">
              <li className="flex min-w-0 flex-wrap items-center gap-2">
                <span>1. In a terminal</span>
                <code
                  translate="no"
                  className="max-w-full overflow-x-auto rounded-md border border-line bg-[#05070c] px-1.5 py-0.5 font-mono text-[11.5px] break-all text-emerald-300"
                >
                  {GUARD_PLUGIN_INSTALL_CLI}
                </code>
                <CopyButton text={GUARD_PLUGIN_INSTALL_CLI} />
                <span className="text-ink-faint">
                  or in Claude Code:{" "}
                  <span translate="no" className="font-mono text-[11.5px]">
                    {GUARD_PLUGIN_INSTALL_SLASH.join(", then ")}
                  </span>
                </span>
              </li>
              <li>
                2. Save the policy below as{" "}
                <span translate="no" className="font-mono text-[11.5px] text-emerald-400">
                  {RUNTIME_GUARD_POLICY_PATH}
                </span>{" "}
                (or run{" "}
                <span translate="no" className="font-mono text-[11.5px] text-emerald-300">
                  /blastradius:audit-mcp-stack
                </span>
                )
              </li>
            </ol>
          </div>
        )}
        {tab === "receipt" && (
          <p translate="no" className="truncate font-mono text-[11.5px] text-ink-muted">
            sha256 <span className="text-emerald-400">{trustReceipt.receiptHash}</span>
          </p>
        )}
        {tab === "claude" && (
          <div className="flex flex-col gap-1.5 text-[12.5px] text-ink-muted">
            <p>
              Merge into{" "}
              <span translate="no" className="font-mono text-[11.5px] text-emerald-400">
                {claudeCode.path}
              </span>
              :{" "}
              {claudeCode.settings.permissions.ask.length} ask rule
              {claudeCode.settings.permissions.ask.length === 1 ? "" : "s"} cut {claudeCode.coverage.pathsCovered}/
              {claudeCode.coverage.lethalPaths} lethal paths
              {claudeCode.ungatedToolsOnGatedServers.length > 0 &&
                ` · ${claudeCode.ungatedToolsOnGatedServers.length} read tools on gated servers stay prompt-free`}
            </p>
            {claudeCode.gates.length > 0 && (
              <ul className="flex flex-wrap gap-1.5">
                {claudeCode.gates.map((gate) => (
                  <li
                    key={gate.rule}
                    title={gate.reason}
                    translate="no"
                    className="rounded-[5px] border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-amber-300"
                  >
                    ask · {gate.tool ?? `${gate.serverName} (all tools)`}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {tab === "ci" && (
          <p className="text-[12.5px] text-ink-muted">
            Save as{" "}
            <span translate="no" className="font-mono text-[11.5px] text-emerald-400">
              {CI_WORKFLOW_PATH}
            </span>
            . It fails PRs whose MCP stack scores ≥ {ciThreshold}; env values are redacted with jq before upload.
          </p>
        )}
        <pre
          translate="no"
          className="scroll-thin max-h-72 overflow-auto rounded-[10px] border border-line bg-[#05070c] p-3 font-mono text-[11.5px] leading-relaxed text-ink-muted"
        >
          {exportText}
        </pre>
      </div>
    </section>
  );
}
