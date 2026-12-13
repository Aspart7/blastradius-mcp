"use client";

import { Plug } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { AttackGraph } from "@/components/AttackGraph";
import { ConnectMcpModal } from "@/components/ConnectMcpModal";
import { ControlPanel } from "@/components/ControlPanel";
import { EvidenceInspector } from "@/components/EvidenceInspector";
import { RemediationPanel } from "@/components/RemediationPanel";
import { SimulationPanel } from "@/components/SimulationPanel";
import { addWellknownServer, prettyConfig, swapServerWithAlternative } from "@/components/stackEditing";
import { gradeTextClass, Pill, SectionTitle, Spinner } from "@/components/ui";
import {
  readApiError,
  type AdapterCapabilityStatus,
  type AnalyzeResponse,
  type GraphMode,
  type RiskGrade,
  type SimulateResponse,
  type WellknownSearchCandidate,
} from "@/components/types";
import { toolLevelFriction } from "@/lib/engine/claudeCode";
import type { PresetStack } from "@/lib/engine/types";

interface PreviousRun {
  score: number;
  grade: RiskGrade;
  paths: number;
}

interface AnalyzeOptions {
  stackId: string;
  compare: boolean;
  notice?: string | null;
}

function slugStackId(raw: string): string {
  const slug = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  return slug || "custom-stack";
}

/* ----------------------------------------------------------------------------------------------- */

function BrandMark() {
  return (
    <svg viewBox="0 0 32 32" className="size-8 shrink-0" aria-hidden>
      <circle cx="16" cy="16" r="14.5" fill="none" stroke="#f43f5e" strokeOpacity="0.35" />
      <circle cx="16" cy="16" r="9.5" fill="none" stroke="#f59e0b" strokeOpacity="0.55" strokeDasharray="3 2.5" />
      <circle cx="16" cy="16" r="4.2" fill="#f43f5e" />
      <path d="M16 1.5 V7 M16 25 V30.5 M1.5 16 H7 M25 16 H30.5" stroke="#e6ebf5" strokeOpacity="0.5" strokeWidth="1.2" />
    </svg>
  );
}

type DotTone = "live" | "fallback" | "idle";

function AdapterBadge({ name, value, tone, title }: { name: string; value: string; tone: DotTone; title: string }) {
  const dot = tone === "live" ? "bg-safe" : tone === "fallback" ? "bg-gate" : "bg-ink-faint";
  return (
    <span
      title={title}
      className="inline-flex items-center gap-2 rounded-md border border-line bg-panel px-2.5 py-1.5 font-mono text-[11px]"
    >
      <span className={`size-1.5 rounded-full ${dot} ${tone === "live" ? "shadow-[0_0_6px_#10b981]" : ""}`} />
      <span className="text-ink-muted">{name}</span>
      <span className="text-ink">{value}</span>
    </span>
  );
}

function KpiCard({
  label,
  children,
  footer,
  accent,
}: {
  label: string;
  children: React.ReactNode;
  footer: React.ReactNode;
  accent: "leak" | "gate" | "safe" | "neutral";
}) {
  const bar = { leak: "bg-leak", gate: "bg-gate", safe: "bg-safe", neutral: "bg-line-strong" }[accent];
  return (
    <div className="panel relative flex min-w-0 flex-col gap-1 overflow-hidden p-3.5">
      <span className={`absolute inset-x-0 top-0 h-0.5 ${bar}`} aria-hidden />
      <p className="eyebrow">{label}</p>
      <div className="flex items-baseline gap-2">{children}</div>
      <div className="font-mono text-[11px] leading-snug text-ink-muted">{footer}</div>
    </div>
  );
}

function KpiRow({ data, previous }: { data: AnalyzeResponse; previous: PreviousRun | null }) {
  const { analysis, policy } = data;
  const { minCut } = analysis;
  const cross = analysis.attackPaths.filter((p) => p.kind === "cross_server_trifecta").length;
  const single = analysis.attackPaths.length - cross;
  const scoreDelta = previous ? analysis.blastRadiusScore - previous.score : 0;
  const pathDelta = previous ? analysis.totalAttackPaths - previous.paths : 0;
  const gates = minCut.checkpoints.length;
  const toolLevel = toolLevelFriction(analysis);

  return (
    <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      <KpiCard
        label="Blast Radius Score"
        accent={analysis.blastRadiusScore >= 60 ? "leak" : analysis.blastRadiusScore >= 30 ? "gate" : "safe"}
        footer={
          previous && scoreDelta !== 0 ? (
            <span className={scoreDelta < 0 ? "text-emerald-400" : "text-rose-400"}>
              {scoreDelta < 0 ? "▼" : "▲"} {Math.abs(scoreDelta)} vs previous ({previous.score} {previous.grade})
            </span>
          ) : (
            <span>0 = isolated · 100 = full trifecta</span>
          )
        }
      >
        <span className={`font-mono text-3xl font-semibold tabular-nums ${gradeTextClass(analysis.riskGrade)}`}>
          {analysis.blastRadiusScore}
        </span>
        <span className="font-mono text-[12px] text-ink-faint">/100</span>
        <span className={`ml-auto font-mono text-[12px] font-bold ${gradeTextClass(analysis.riskGrade)}`}>
          {analysis.riskGrade}
        </span>
      </KpiCard>

      <KpiCard
        label="Lethal Trifecta Paths"
        accent={analysis.totalAttackPaths > 0 ? "leak" : "safe"}
        footer={
          previous && pathDelta !== 0 ? (
            <span className={pathDelta < 0 ? "text-emerald-400" : "text-rose-400"}>
              {pathDelta < 0 ? "▼" : "▲"} {Math.abs(pathDelta)} vs previous ({previous.paths} chains)
            </span>
          ) : analysis.totalAttackPaths > 0 ? (
            <span>
              {cross} cross-server · {single} single-server{analysis.attackPathsTruncated ? " (top shown)" : ""}
            </span>
          ) : (
            <span>no complete Untrusted → Private → Sink chain</span>
          )
        }
      >
        <span className={`font-mono text-3xl font-semibold tabular-nums ${analysis.totalAttackPaths > 0 ? "text-rose-400" : "text-emerald-400"}`}>
          {analysis.totalAttackPaths}
        </span>
        <span className="font-mono text-[12px] text-ink-faint">chains</span>
      </KpiCard>

      <KpiCard
        label="Min-Cut Human Gates"
        accent={gates > 0 ? "gate" : "safe"}
        footer={
          gates > 0 ? (
            toolLevel ? (
              <span title="Claude Code permissions.ask rules generated from the Min-Cut, vs asking on every tool">
                {toolLevel.asked} of {toolLevel.total} tools ask ·{" "}
                <span className="text-amber-300">{toolLevel.reductionPct}% fewer prompts</span>
              </span>
            ) : (
              <span>
                vs {minCut.naivePromptCount} naive prompts ·{" "}
                <span className="text-amber-300">{minCut.frictionReductionPct}% less alert fatigue</span>
              </span>
            )
          ) : (
            <span>no gate required</span>
          )
        }
      >
        <span className="font-mono text-3xl font-semibold tabular-nums text-amber-300">{gates}</span>
        <span className="truncate font-mono text-[12px] text-ink-faint" title={minCut.checkpoints.map((c) => c.serverName).join(", ")}>
          {gates > 0 ? minCut.checkpoints.map((c) => c.serverName).join(", ") : "gates"}
        </span>
      </KpiCard>

      <KpiCard
        label="Post-Policy Posture"
        accent={policy.totalLethalPathsAfter === 0 ? "safe" : "leak"}
        footer={
          <span>
            {minCut.coveragePct}% of chains severed · algo {minCut.algorithm}
          </span>
        }
      >
        <span className={`font-mono text-2xl font-semibold ${policy.totalLethalPathsAfter === 0 ? "text-emerald-400" : "text-rose-400"}`}>
          {policy.riskGradeAfter}
        </span>
        <span className="font-mono text-[12px] text-ink-muted">· {policy.totalLethalPathsAfter} active chains</span>
      </KpiCard>
    </div>
  );
}

function CommandCenterSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-busy="true">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="panel h-[104px] animate-pulse" />
        ))}
      </div>
      <div className="panel flex h-[420px] items-center justify-center gap-2 font-mono text-[12px] text-ink-muted">
        <Spinner /> enriching via Wellknown · enumerating Lethal Trifecta paths · solving Min-Cut…
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------------------------------------- */

export function Workbench({
  presets,
  initialCapabilities,
}: {
  presets: PresetStack[];
  initialCapabilities: AdapterCapabilityStatus;
}) {
  const firstPreset = presets[0];
  const [editorText, setEditorText] = useState(() => (firstPreset ? prettyConfig(firstPreset.config) : ""));
  const [activePresetId, setActivePresetId] = useState<string | null>(firstPreset?.id ?? null);
  const [stackId, setStackId] = useState(firstPreset?.id ?? "custom-stack");
  const [enrich, setEnrich] = useState(true);

  const [data, setData] = useState<AnalyzeResponse | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [previous, setPrevious] = useState<PreviousRun | null>(null);
  const [capabilities, setCapabilities] = useState(initialCapabilities);

  const [mode, setMode] = useState<GraphMode>("before");
  const [selectedServerId, setSelectedServerId] = useState<string | null>(null);
  const [swappingKey, setSwappingKey] = useState<string | null>(null);

  const [sim, setSim] = useState<SimulateResponse | null>(null);
  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);

  const [connectOpen, setConnectOpen] = useState(false);

  const analyzeAbort = useRef<AbortController | null>(null);
  const simAbort = useRef<AbortController | null>(null);
  const dataRef = useRef<AnalyzeResponse | null>(null);
  dataRef.current = data;

  const resetSimulation = useCallback(() => {
    simAbort.current?.abort();
    setSim(null);
    setSimError(null);
    setSimLoading(false);
  }, []);

  const runAnalyze = useCallback(
    async (text: string, enrichWithWellknown: boolean, opts: AnalyzeOptions) => {
      analyzeAbort.current?.abort();
      const controller = new AbortController();
      analyzeAbort.current = controller;
      const before = dataRef.current;

      setAnalyzing(true);
      setAnalyzeError(null);
      setNotice(null);
      try {
        const res = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            stackId: opts.stackId,
            rawConfig: text,
            enrichWithWellknown,
            includeNarrative: true,
            includeAlternatives: true,
          }),
          signal: controller.signal,
        });
        if (!res.ok) {
          setAnalyzeError(await readApiError(res, `Analysis failed (HTTP ${res.status}).`));
          return;
        }
        const body = (await res.json()) as AnalyzeResponse;
        if (controller.signal.aborted) return;

        setPrevious(
          opts.compare && before
            ? {
                score: before.analysis.blastRadiusScore,
                grade: before.analysis.riskGrade,
                paths: before.analysis.totalAttackPaths,
              }
            : null
        );
        setData(body);
        setCapabilities(body.capabilities);
        setSelectedServerId(null);
        setMode("before");
        if (opts.notice) setNotice(opts.notice);
      } catch (err) {
        if (controller.signal.aborted) return;
        setAnalyzeError(err instanceof Error ? `Network error: ${err.message}` : "Network error.");
      } finally {
        if (analyzeAbort.current === controller) {
          analyzeAbort.current = null;
          setAnalyzing(false);
        }
      }
    },
    []
  );

  // Auto-run the first preset so the Workbench opens live. The ref guard (not an abort in cleanup)
  // keeps React Strict Mode's double effect from firing two analyses.
  const autoRan = useRef(false);
  useEffect(() => {
    if (autoRan.current || !firstPreset) return;
    autoRan.current = true;
    void runAnalyze(prettyConfig(firstPreset.config), true, { stackId: firstPreset.id, compare: false });
  }, [firstPreset, runAnalyze]);

  useEffect(
    () => () => {
      analyzeAbort.current?.abort();
      simAbort.current?.abort();
    },
    []
  );

  const handlePreset = (preset: PresetStack) => {
    const text = prettyConfig(preset.config);
    setEditorText(text);
    setActivePresetId(preset.id);
    setStackId(preset.id);
    setPrevious(null);
    resetSimulation();
    void runAnalyze(text, enrich, { stackId: preset.id, compare: false });
  };

  const handleManualAnalyze = () => {
    resetSimulation();
    void runAnalyze(editorText, enrich, { stackId, compare: true });
  };

  const handleEditorChange = (text: string) => {
    setEditorText(text);
    if (activePresetId !== null) {
      setActivePresetId(null);
      setStackId("custom-stack");
    }
  };

  const handleAddWellknown = (candidate: WellknownSearchCandidate) => {
    const result = addWellknownServer(editorText, {
      handle: candidate.handle,
      primaryEndpointUrl: candidate.primaryEndpointUrl,
    });
    if (!result.ok) {
      setAnalyzeError(result.error);
      return;
    }
    const nextId = activePresetId ? slugStackId(`${activePresetId}-extended`) : stackId;
    setEditorText(result.text);
    setActivePresetId(null);
    setStackId(nextId);
    resetSimulation();
    void runAnalyze(result.text, enrich, {
      stackId: nextId,
      compare: true,
      notice: `Added "${result.key}" from Wellknown (@${candidate.handle}).`,
    });
  };

  const handleSwap = async (forServerName: string, candidate: WellknownSearchCandidate) => {
    const result = swapServerWithAlternative(editorText, forServerName, {
      handle: candidate.handle,
      primaryEndpointUrl: candidate.primaryEndpointUrl,
    });
    if (!result.ok) {
      setAnalyzeError(result.error);
      return;
    }
    const nextId = slugStackId(stackId.endsWith("-hardened") ? stackId : `${stackId}-hardened`);
    setSwappingKey(`${forServerName}:${candidate.handle}`);
    setEditorText(result.text);
    setActivePresetId(null);
    setStackId(nextId);
    resetSimulation();
    try {
      await runAnalyze(result.text, enrich, {
        stackId: nextId,
        compare: true,
        notice: `Swapped "${forServerName}" → "${result.key}" (@${candidate.handle}), re-analyzed from its Wellknown record.`,
      });
    } finally {
      setSwappingKey(null);
    }
  };

  const handleSimulate = async () => {
    simAbort.current?.abort();
    const controller = new AbortController();
    simAbort.current = controller;
    setSimLoading(true);
    setSimError(null);
    try {
      const res = await fetch("/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ stackId: data?.analysis.stackId ?? stackId, rawConfig: editorText }),
        signal: controller.signal,
      });
      if (!res.ok) {
        setSimError(await readApiError(res, `Simulation failed (HTTP ${res.status}).`));
        return;
      }
      const body = (await res.json()) as SimulateResponse;
      if (!controller.signal.aborted) setSim(body);
    } catch (err) {
      if (!controller.signal.aborted) {
        setSimError(err instanceof Error ? `Network error: ${err.message}` : "Network error.");
      }
    } finally {
      if (simAbort.current === controller) {
        simAbort.current = null;
        setSimLoading(false);
      }
    }
  };

  const closeConnect = useCallback(() => setConnectOpen(false), []);

  /* Adapter badges reflect what actually happened on the last run, not just configuration. */
  const enrichedCount = data?.analysis.servers.filter((s) => s.wellknown?.dataSource === "wellknown_live").length ?? 0;
  const wkBadge: { value: string; tone: DotTone } = !data
    ? { value: capabilities.wellknown.mode, tone: "idle" }
    : enrichedCount > 0
      ? { value: `live · ${enrichedCount} enriched`, tone: "live" }
      : data.saferAlternatives.some((g) => g.dataSource === "wellknown_live")
        ? { value: "live · resolve", tone: "live" }
        : { value: "fallback", tone: "fallback" };
  const sandBadge: { value: string; tone: DotTone } = sim
    ? sim.receipt.executionMode === "sandcovery_live"
      ? { value: "live · teardown ✓", tone: "live" }
      : { value: "deterministic fallback", tone: "fallback" }
    : capabilities.sandcovery.configured
      ? { value: "ready", tone: "live" }
      : { value: "fallback", tone: "fallback" };
  const narrativeMode = data?.narrative?.mode ?? capabilities.gemini.narrativeMode;
  const geminiBadge: { value: string; tone: DotTone } =
    narrativeMode === "gemini_live"
      ? { value: "live", tone: "live" }
      : {
          value: data?.narrative?.fallbackReason ? `template · ${data.narrative.fallbackReason}` : "template",
          tone: "fallback",
        };

  const selectedServer = data?.analysis.servers.find((s) => s.id === selectedServerId) ?? null;

  return (
    <div className="mx-auto flex min-h-screen max-w-[1600px] flex-col gap-4 overflow-x-clip px-4 py-4 lg:px-6">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
        <div className="flex items-center gap-3">
          <BrandMark />
          <div>
            <h1 className="text-[17px] leading-tight font-semibold tracking-tight text-ink">
              Blast<span className="text-rose-400">Radius</span>
            </h1>
            <p className="font-mono text-[10.5px] tracking-wide text-ink-faint">
              COMPOSITIONAL MULTI-MCP ATTACK SIMULATOR · MIN-CUT HUMAN OVERSIGHT
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <AdapterBadge
            name="Wellknown"
            value={wkBadge.value}
            tone={wkBadge.tone}
            title={`${capabilities.wellknown.mode} · ${capabilities.wellknown.rateLimitPerMin} req/min`}
          />
          <AdapterBadge
            name="Sandcovery"
            value={sandBadge.value}
            tone={sandBadge.tone}
            title={`${capabilities.sandcovery.sandboxSlug} · TTL ${capabilities.sandcovery.ttlSeconds}s`}
          />
          <AdapterBadge
            name="Gemini"
            value={geminiBadge.value}
            tone={geminiBadge.tone}
            title={`${capabilities.gemini.model}${data?.narrative?.fallbackReason ? ` · fallback: ${data.narrative.fallbackReason}` : ""}`}
          />
          <button
            type="button"
            onClick={() => setConnectOpen(true)}
            className="inline-flex items-center gap-2 rounded-md border border-safe/50 bg-safe/10 px-3 py-1.5 text-[12.5px] font-semibold text-emerald-200 transition hover:bg-safe/20"
          >
            <Plug className="size-4" />
            Connect MCP <code className="font-mono text-[11px] text-emerald-300/80">/api/mcp</code>
          </button>
        </div>
      </header>

      <main className="grid flex-1 grid-cols-1 gap-4 lg:grid-cols-[340px_minmax(0,1fr)] xl:grid-cols-[380px_minmax(0,1fr)]">
        <ControlPanel
          presets={presets}
          activePresetId={activePresetId}
          onSelectPreset={handlePreset}
          editorText={editorText}
          onEditorChange={handleEditorChange}
          enrich={enrich}
          onEnrichChange={setEnrich}
          onAnalyze={handleManualAnalyze}
          onAddWellknown={handleAddWellknown}
          analyzing={analyzing}
          error={analyzeError}
          warnings={data?.analysis.warnings ?? []}
          notice={notice}
        />

        <div className="flex min-w-0 flex-col gap-4">
          {!data ? (
            analyzeError ? (
              <div className="panel flex h-64 items-center justify-center px-6 text-center font-mono text-[12px] text-rose-300">
                {analyzeError}
              </div>
            ) : (
              <CommandCenterSkeleton />
            )
          ) : (
            <>
              <KpiRow data={data} previous={previous} />

              <section className="panel flex flex-col gap-3 p-4">
                <SectionTitle
                  index="A"
                  title="Compositional Attack Graph"
                  aside={
                    <div className="flex items-center gap-2">
                      {analyzing && <Spinner className="text-amber-300" />}
                      <Pill>{data.analysis.stackId}</Pill>
                      <Pill>{data.analysis.servers.length} servers</Pill>
                    </div>
                  }
                />
                <AttackGraph
                  analysis={data.analysis}
                  mode={mode}
                  onModeChange={setMode}
                  selectedServerId={selectedServerId}
                  onSelectServer={setSelectedServerId}
                  busy={analyzing}
                />
                {selectedServer && (
                  <EvidenceInspector
                    server={selectedServer}
                    analysis={data.analysis}
                    onClose={() => setSelectedServerId(null)}
                  />
                )}
              </section>

              <SimulationPanel
                result={sim}
                loading={simLoading}
                error={simError}
                canRun={!analyzing}
                sandcoveryConfigured={capabilities.sandcovery.configured}
                naivePromptCount={data.analysis.minCut.naivePromptCount}
                checkpointCount={data.analysis.minCut.checkpoints.length}
                onRun={handleSimulate}
              />

              <RemediationPanel data={data} swappingKey={swappingKey} onSwap={handleSwap} />
            </>
          )}
        </div>
      </main>

      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 font-mono text-[10.5px] text-ink-faint">
        <span>Every result carries its provenance: *_live vs *_fallback — nothing simulated is shown as live.</span>
        <span>Agent Stack 48 · Track 02 · Wellknown · Sandcovery · Human+AI Trust</span>
      </footer>

      <ConnectMcpModal open={connectOpen} onClose={closeConnect} />
    </div>
  );
}
