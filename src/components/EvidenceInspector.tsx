"use client";

import { X } from "lucide-react";
import { Pill, ROLE_META } from "@/components/ui";
import type { BlastRadiusAnalysis, ClassifiedServer } from "@/components/types";
import type { WellknownObservedTool } from "@/lib/engine/types";

function ObservedToolList({ tools }: { tools: WellknownObservedTool[] }) {
  return (
    <ul className="flex flex-wrap gap-1">
      {tools.map((tool) => (
        <li
          key={tool.name}
          className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
            tool.destructiveHint ? "border-leak/40 bg-leak/10 text-rose-300" : "border-line-strong bg-canvas text-ink"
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
  const weak = server.wellknownCandidate;
  const wkDeclared = wk?.declaredTools && wk.declaredTools.length > 0 ? wk.declaredTools : server.declaredTools;
  const declaredLabel =
    wk?.declaredTools && wk.declaredTools.length > 0 ? "DECLARED (Wellknown record)" : "DECLARED (mcp.json)";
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
            <p className="eyebrow">Declared vs Observed (Wellknown)</p>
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
              <p className="font-mono text-[11px] text-ink-muted">
                <a
                  href={`https://wellknown.network/agents/${encodeURIComponent(wk.handle)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-emerald-300 underline decoration-dotted underline-offset-2 hover:text-emerald-200"
                >
                  @{wk.handle} ↗
                </a>{" "}
                · <span className="text-emerald-400">{wk.dataSource}</span>
                {matchLabel && <span className="text-ink-faint"> · matched by {matchLabel}</span>}
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">{declaredLabel}</p>
                  <ToolList tools={wkDeclared} empty="No tools declared." />
                </div>
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">
                    OBSERVED (Wellknown{surface?.serverVersion ? ` · v${surface.serverVersion}` : ""})
                  </p>
                  {surface && surface.tools.length > 0 ? (
                    <ObservedToolList tools={surface.tools} />
                  ) : observed.length > 0 ? (
                    <ToolList tools={observed} empty="" />
                  ) : (
                    <p className="font-mono text-[11px] text-ink-faint">
                      {wk.observationBasis === "auth_boundary"
                        ? "Not observable: the endpoint answers only behind authentication."
                        : "No tools observed yet."}
                    </p>
                  )}
                </div>
              </div>
              {shadowTools.length > 0 && (
                <p className="rounded border border-leak/30 bg-leak/10 px-2 py-1 font-mono text-[11px] text-rose-300">
                  {shadowTools.length} observed tool(s) not declared locally: {shadowTools.join(", ")}
                </p>
              )}
              {surface && (
                <p
                  className={`rounded border px-2 py-1 font-mono text-[11px] ${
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
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">OBSERVED OAUTH SCOPES (live endpoint)</p>
                  <ToolList tools={wk.oauthScopes ?? []} empty="" />
                </div>
              )}
              {wk.observationNote && (
                <p className="text-[11px] leading-snug text-ink-faint">Wellknown: {wk.observationNote}</p>
              )}
              {wk.capabilities.length > 0 && (
                <div>
                  <p className="mb-1 font-mono text-[10.5px] text-ink-faint">DERIVED CAPABILITIES</p>
                  <ToolList tools={wk.capabilities} empty="" />
                </div>
              )}
            </>
          ) : weak ? (
            <>
              <div className="rounded border border-gate/30 bg-gate/5 px-2 py-1.5">
                <p className="font-mono text-[11px] text-amber-200">
                  Closest registry hit:{" "}
                  <a
                    href={`https://wellknown.network/agents/${encodeURIComponent(weak.handle)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline decoration-dotted underline-offset-2 hover:text-amber-100"
                  >
                    @{weak.handle} ↗
                  </a>{" "}
                  · {weak.status} · score {weak.score.toFixed(2)}
                </p>
                <p className="mt-1 text-[11.5px] leading-snug text-ink-muted">
                  Weak match ({weak.reason}). Shown for information only — it did <strong>not</strong> contribute any taint
                  roles or attack paths. Add an explicit <code className="font-mono text-ink">wellknownHandle</code> to
                  bind this server to a registry record.
                </p>
              </div>
              <p className="mb-1 font-mono text-[10.5px] text-ink-faint">DECLARED (mcp.json)</p>
              <ToolList tools={server.declaredTools} empty="No tools declared." />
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
