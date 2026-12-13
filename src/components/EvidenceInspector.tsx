"use client";

import { X } from "lucide-react";
import { Pill, ROLE_META } from "@/components/ui";
import type { BlastRadiusAnalysis, ClassifiedServer } from "@/components/types";
import type { WellknownObservedTool } from "@/lib/engine/types";

function ObservedToolList({ tools }: { tools: WellknownObservedTool[] }) {
  return (
    <ul translate="no" className="flex flex-wrap gap-1">
      {tools.map((tool) => (
        <li
          key={tool.name}
          className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
            tool.destructiveHint ? "border-leak/40 bg-leak/10 text-rose-300" : "border-line-strong bg-well text-ink"
          }`}
          title={[
            tool.readOnlyHint ? "readOnlyHint" : null,
            tool.destructiveHint ? "destructiveHint" : null,
            tool.openWorldHint ? "openWorldHint" : null,
          ]
            .filter(Boolean)
            .join(" · ") || "no annotations"}
        >
          {tool.name}
          {tool.readOnlyHint && <span className="ml-1 text-emerald-400">RO</span>}
          {tool.destructiveHint && <span className="ml-1">!</span>}
        </li>
      ))}
    </ul>
  );
}

const ROLE_EDGE: Record<string, string> = {
  exfiltration_sink: "#f43f5e",
  private_data: "#f59e0b",
  untrusted_input: "#38bdf8",
};

function Caption({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <p className={`text-[12.5px] font-medium text-ink ${className}`}>{children}</p>;
}

function SubCaption({ children }: { children: React.ReactNode }) {
  return <p className="mb-1 text-[11.5px] text-ink-faint">{children}</p>;
}

function ToolList({ tools, empty }: { tools: string[]; empty: string }) {
  if (tools.length === 0) {
    return <p className="text-[12px] text-ink-faint">{empty}</p>;
  }
  return (
    <ul translate="no" className="flex flex-wrap gap-1">
      {tools.map((tool) => (
        <li key={tool} className="rounded-[5px] border border-line-strong bg-well px-1.5 py-0.5 font-mono text-[11px] text-ink">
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
  const weak = server.wellknownCandidate;
  const wkDeclared = wk?.declaredTools && wk.declaredTools.length > 0 ? wk.declaredTools : server.declaredTools;
  const declaredLabel =
    wk?.declaredTools && wk.declaredTools.length > 0 ? "Declared (Wellknown record)" : "Declared (mcp.json)";
  const declared = new Set([...server.declaredTools, ...(wk?.declaredTools ?? [])]);
  const observed = wk?.observedTools ?? [];
  // Only meaningful when something was declared; a server added straight from the registry declares nothing.
  const shadowTools = declared.size > 0 ? observed.filter((tool) => !declared.has(tool)) : [];
  const surface = wk?.observedSurface ?? null;
  const matchLabel =
    wk?.matchedBy === "explicit_handle"
      ? "explicit wellknownHandle"
      : wk?.matchedBy === "package_identity"
        ? "same npm package"
        : wk?.matchedBy === "endpoint_identity"
          ? "same remote endpoint"
          : null;
  const edgeRole = (["exfiltration_sink", "private_data", "untrusted_input"] as const).find((r) => server.roles.includes(r));
  const edgeColor = edgeRole ? ROLE_EDGE[edgeRole] : "rgba(255,255,255,0.15)";
  const launch = server.url ?? [server.command, ...server.args].filter(Boolean).join(" ");

  return (
    <section
      aria-label={`Evidence for ${server.name}`}
      className="relative overflow-hidden rounded-[10px] border border-line-strong bg-panel-raised/70 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
    >
      <span aria-hidden="true" className="absolute inset-x-0 top-0 h-[2px]" style={{ background: `linear-gradient(90deg, ${edgeColor}, transparent 85%)` }} />
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[12px] text-ink-faint">Evidence Inspector</p>
          <h3 translate="no" className="mt-0.5 truncate text-[16px] font-semibold text-ink">
            {server.name}
          </h3>
          <p translate="no" className="mt-0.5 truncate font-mono text-[11px] text-ink-muted" title={launch}>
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
            className="ml-1 rounded-md p-1 text-ink-muted transition-colors hover:bg-white/10 hover:text-ink"
          >
            <X aria-hidden="true" className="size-4" />
          </button>
        </div>
      </header>

      {checkpoint && (
        <div className="mt-3 rounded-r-lg border-l-2 border-gate bg-gate/10 py-2.5 pr-3 pl-3">
          <p className="text-[13px] font-semibold text-amber-300">
            Min-Cut human gate, severs {checkpoint.pathsSevered} path{checkpoint.pathsSevered === 1 ? "" : "s"}
          </p>
          <p className="mt-1 text-[13px] text-ink">{checkpoint.suggestedGateAction}</p>
          <p className="mt-1.5 font-mono text-[11.5px] text-amber-200/80">“{checkpoint.humanPromptPreview}”</p>
        </div>
      )}

      <div className="mt-3 grid gap-4 lg:grid-cols-2">
        <div className="flex flex-col gap-2">
          <Caption>Classification signals ({server.evidence.length})</Caption>
          {server.evidence.length === 0 ? (
            <p className="text-[12px] text-ink-faint">No taint signals matched.</p>
          ) : (
            <ul className="scroll-thin flex max-h-56 flex-col gap-1.5 overflow-y-auto pr-1">
              {server.evidence.map((ev, idx) => (
                <li key={`${ev.role}-${ev.signalSource}-${idx}`} className="surface-well px-2.5 py-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Pill tone={ROLE_META[ev.role].tone}>{ROLE_META[ev.role].short}</Pill>
                    <span className="font-mono text-[10.5px] text-ink-faint">
                      {ev.signalSource} · {ev.confidence}
                    </span>
                  </div>
                  <p className="mt-1 text-[12.5px] leading-snug text-ink-muted">{ev.reason}</p>
                </li>
              ))}
            </ul>
          )}
          <Caption className="mt-1">Env keys (values stripped)</Caption>
          {server.envKeys.length === 0 ? (
            <p className="text-[12px] text-ink-faint">None configured.</p>
          ) : (
            <ul translate="no" className="flex flex-wrap gap-1">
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
            <Caption>Declared vs Observed (Wellknown)</Caption>
            {wk ? (
              <div className="flex items-center gap-1.5">
                <Pill tone={wk.status === "live" ? "safe" : "neutral"}>{wk.status}</Pill>
                <Pill tone={wk.claimVerified ? "safe" : "neutral"}>
                  {wk.claimVerified ? "verified" : "unverified"}
                </Pill>
              </div>
            ) : weak ? (
              <Pill tone="gate">weak match · ignored</Pill>
            ) : (
              <Pill>not enriched</Pill>
            )}
          </div>
          {wk ? (
            <>
              <p className="text-[12px] text-ink-muted">
                <a
                  href={`https://wellknown.network/agents/${encodeURIComponent(wk.handle)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  translate="no"
                  className="font-mono text-[11.5px] text-emerald-300 underline decoration-dotted underline-offset-2 transition-colors hover:text-emerald-200"
                >
                  @{wk.handle} ↗
                </a>{" "}
                · <span className="font-mono text-[11.5px] text-emerald-400">{wk.dataSource}</span>
                {matchLabel && <span className="text-ink-faint"> · matched by {matchLabel}</span>}
              </p>
              <div className="grid gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-2">
                <div className="bg-rail p-2.5">
                  <SubCaption>{declaredLabel}</SubCaption>
                  <ToolList tools={wkDeclared} empty="No tools declared." />
                </div>
                <div className="bg-rail p-2.5">
                  <SubCaption>
                    Observed (Wellknown{surface?.serverVersion ? `, v${surface.serverVersion}` : ""})
                  </SubCaption>
                  {surface && surface.tools.length > 0 ? (
                    <ObservedToolList tools={surface.tools} />
                  ) : observed.length > 0 ? (
                    <ToolList tools={observed} empty="" />
                  ) : (
                    <p className="text-[12px] text-ink-faint">
                      {wk.observationBasis === "auth_boundary"
                        ? "Not observable: the endpoint answers only behind authentication."
                        : "No tools observed yet."}
                    </p>
                  )}
                </div>
              </div>
              {shadowTools.length > 0 && (
                <p className="rounded-md border border-leak/30 bg-leak/10 px-2 py-1 text-[12px] text-rose-300">
                  {shadowTools.length} observed tool(s) not declared locally:{" "}
                  <span translate="no" className="font-mono text-[11.5px]">
                    {shadowTools.join(", ")}
                  </span>
                </p>
              )}
              {surface && (
                <p
                  className={`rounded-md border px-2 py-1 text-[12px] ${
                    surface.hiddenText.total > 0
                      ? "border-leak/30 bg-leak/10 text-rose-300"
                      : "border-safe/30 bg-safe/5 text-emerald-300"
                  }`}
                >
                  Hidden-text scan:{" "}
                  {surface.hiddenText.total > 0
                    ? `${surface.hiddenText.total} finding(s) · ${surface.hiddenText.level}${
                        surface.hiddenText.kinds.length ? ` · ${surface.hiddenText.kinds.join(", ")}` : ""
                      } (tool-poisoning risk)`
                    : `clean across ${surface.toolCount} observed tool(s)`}
                </p>
              )}
              {(wk.oauthScopes?.length ?? 0) > 0 && (
                <div>
                  <SubCaption>Observed OAuth scopes (live endpoint)</SubCaption>
                  <ToolList tools={wk.oauthScopes ?? []} empty="" />
                </div>
              )}
              {wk.observationNote && (
                <p className="text-[11px] leading-snug text-ink-faint">Wellknown: {wk.observationNote}</p>
              )}
              {wk.capabilities.length > 0 && (
                <div>
                  <SubCaption>Derived capabilities</SubCaption>
                  <ToolList tools={wk.capabilities} empty="" />
                </div>
              )}
            </>
          ) : weak ? (
            <>
              <div className="rounded-md border border-gate/30 bg-gate/5 px-2.5 py-1.5">
                <p className="text-[12px] text-amber-200">
                  Closest registry hit:{" "}
                  <a
                    href={`https://wellknown.network/agents/${encodeURIComponent(weak.handle)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    translate="no"
                    className="font-mono text-[11.5px] underline decoration-dotted underline-offset-2 transition-colors hover:text-amber-100"
                  >
                    @{weak.handle} ↗
                  </a>{" "}
                  · {weak.status} · score {weak.score.toFixed(2)}
                </p>
                <p className="mt-1 text-[12px] leading-snug text-ink-muted">
                  Weak match ({weak.reason}). Shown for information only: it did <strong>not</strong> contribute any taint
                  roles or attack paths. Add an explicit <code className="font-mono text-ink">wellknownHandle</code> to
                  bind this server to a registry record.
                </p>
              </div>
              <SubCaption>Declared (mcp.json)</SubCaption>
              <ToolList tools={server.declaredTools} empty="No tools declared." />
            </>
          ) : (
            <>
              <p className="text-[12.5px] text-ink-muted">
                Enable “Enrich via Wellknown” or add a <code className="font-mono text-ink">wellknownHandle</code> to compare
                declared vs observed tools.
              </p>
              <SubCaption>Declared (mcp.json)</SubCaption>
              <ToolList tools={server.declaredTools} empty="No tools declared." />
            </>
          )}
          <Caption className="mt-1">Chains through this server</Caption>
          <p className="text-[13px] text-ink tabular-nums">
            {involvedPaths.length} reported path{involvedPaths.length === 1 ? "" : "s"}, risk weight {server.riskWeight}
          </p>
        </div>
      </div>
    </section>
  );
}
