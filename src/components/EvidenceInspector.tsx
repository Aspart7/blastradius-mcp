"use client";

import { X } from "lucide-react";
import { Pill, ROLE_META } from "@/components/ui";
import type { BlastRadiusAnalysis, ClassifiedServer } from "@/components/types";

function ToolList({ tools, empty }: { tools: string[]; empty: string }) {
  if (tools.length === 0) {
    return <p className="font-mono text-[11px] text-ink-faint">{empty}</p>;
  }
  return (
    <ul className="flex flex-wrap gap-1">
      {tools.map((tool) => (
        <li key={tool} className="rounded border border-line-strong bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink">
          {tool}
        </li>
      ))}
    </ul>
  );
}

export function EvidenceInspector({
  server,
  analysis,
  onClose,
}: {
  server: ClassifiedServer;
  analysis: BlastRadiusAnalysis;
  onClose: () => void;
}) {
  const checkpoint = analysis.minCut.checkpoints.find((cp) => cp.serverId === server.id);
  const involvedPaths = analysis.attackPaths.filter((p) => p.involvedServerIds.includes(server.id));
  const wk = server.wellknown;
  const declared = new Set(server.declaredTools);
  const observed = wk?.observedTools ?? [];
  const shadowTools = observed.filter((tool) => !declared.has(tool));
  const launch = server.url ?? [server.command, ...server.args].filter(Boolean).join(" ");

  return (
    <section aria-label={`Evidence for ${server.name}`} className="rounded-lg border border-line-strong bg-panel-raised/60 p-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="eyebrow">Evidence Inspector</p>
          <h3 className="mt-0.5 truncate text-base font-semibold text-ink">{server.name}</h3>
          <p className="mt-0.5 truncate font-mono text-[11px] text-ink-muted" title={launch}>
            {server.transport} · {launch || "no launch command"}
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          {server.roles.map((role) => (
            <Pill key={role} tone={ROLE_META[role].tone}>
              {ROLE_META[role].short}
            </Pill>
          ))}
          {server.readOnlyHint && <Pill tone="safe">READ-ONLY</Pill>}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence inspector"
            className="ml-1 rounded p-1 text-ink-muted transition hover:bg-line hover:text-ink"
          >
            <X className="size-4" />
          </button>
        </div>
      </header>

      {checkpoint && (
        <div className="mt-3 rounded-md border border-gate/40 bg-gate/10 p-3">
          <p className="font-mono text-[11px] font-semibold text-amber-300">
            MIN-CUT HUMAN GATE · severs {checkpoint.pathsSevered} path(s)
          </p>
          <p className="mt-1 text-[12.5px] text-ink">{checkpoint.suggestedGateAction}</p>
          <p className="mt-1.5 font-mono text-[11px] text-amber-200/80">“{checkpoint.humanPromptPreview}”</p>
        </div>
      )}

      <div className="mt-3 grid gap-4 lg:grid-cols-2">
        <div className="flex flex-col gap-2">
          <p className="eyebrow">Classification signals ({server.evidence.length})</p>
          {server.evidence.length === 0 ? (
            <p className="font-mono text-[11px] text-ink-faint">No taint signals matched.</p>
          ) : (
            <ul className="scroll-thin flex max-h-56 flex-col gap-1.5 overflow-y-auto pr-1">
              {server.evidence.map((ev, idx) => (
                <li key={`${ev.role}-${ev.signalSource}-${idx}`} className="rounded border border-line bg-canvas/70 px-2 py-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Pill tone={ROLE_META[ev.role].tone}>{ROLE_META[ev.role].short}</Pill>
                    <span className="font-mono text-[10.5px] text-ink-faint">
                      {ev.signalSource} · {ev.confidence}
                    </span>
                  </div>
                  <p className="mt-1 text-[12px] leading-snug text-ink-muted">{ev.reason}</p>
                </li>
              ))}
            </ul>
          )}
          <p className="eyebrow mt-1">Env keys (values stripped)</p>
          {server.envKeys.length === 0 ? (
            <p className="font-mono text-[11px] text-ink-faint">None configured.</p>
          ) : (
            <ul className="flex flex-wrap gap-1">
              {server.envKeys.map((key) => (
                <li key={key} className="rounded border border-gate/30 bg-gate/5 px-1.5 py-0.5 font-mono text-[11px] text-amber-200">
                  {key}=<span className="text-ink-faint">••••</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="eyebrow">Wellknown ground truth</p>
            {wk ? (
              <div className="flex items-center gap-1.5">
                <Pill tone={wk.status === "live" ? "safe" : "neutral"}>{wk.status}</Pill>
                <Pill tone={wk.claimVerified ? "safe" : "neutral"}>
                  {wk.claimVerified ? "verified" : "unverified"}
                </Pill>
              </div>
            ) : (
              <Pill>not enriched</Pill>
            )}
          </div>
          {wk ? (
            <>
              <p className="font-mono text-[11px] text-ink-muted">
                @{wk.handle} · <span className="text-emerald-400">{wk.dataSource}</span>
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">DECLARED (mcp.json)</p>
                  <ToolList tools={server.declaredTools} empty="No tools declared." />
                </div>
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">OBSERVED (Wellknown)</p>
                  <ToolList tools={observed} empty="No tools observed." />
                </div>
              </div>
              {shadowTools.length > 0 && (
                <p className="rounded border border-leak/30 bg-leak/10 px-2 py-1 font-mono text-[11px] text-rose-300">
                  {shadowTools.length} observed tool(s) not declared locally: {shadowTools.join(", ")}
                </p>
              )}
              {wk.capabilities.length > 0 && (
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">DERIVED CAPABILITIES</p>
                  <ToolList tools={wk.capabilities} empty="" />
                </div>
              )}
            </>
          ) : (
            <>
              <p className="text-[12px] text-ink-muted">
                Enable “Enrich via Wellknown” or add a <code className="font-mono text-ink">wellknownHandle</code> to compare
                declared vs observed tools.
              </p>
              <p className="mb-1 font-mono text-[10.5px] text-ink-faint">DECLARED (mcp.json)</p>
              <ToolList tools={server.declaredTools} empty="No tools declared." />
            </>
          )}
          <p className="eyebrow mt-1">Chains through this server</p>
          <p className="font-mono text-[12px] text-ink">
            {involvedPaths.length} reported path(s) · risk weight {server.riskWeight}
          </p>
        </div>
      </div>
    </section>
  );
}
