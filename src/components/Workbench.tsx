"use client";

import { Plug } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  /** Silent refresh of a cached first screen: no busy state, keeps the user's view and selection. */
  background?: boolean;
}

/** A live result of the default preset served from the server cache, with the time it was computed. */
export interface InitialAnalysis {
  data: AnalyzeResponse;
  cachedAt: string;
}

const UTC_TIME = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });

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
    <svg viewBox="0 0 32 32" className="size-8 shrink-0" aria-hidden="true">
      <defs>
        <radialGradient id="brand-core" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#ffd1da" />
          <stop offset="45%" stopColor="#f43f5e" />
          <stop offset="100%" stopColor="#f43f5e" stopOpacity="0" />
        </radialGradient>
      </defs>
      <circle cx="16" cy="16" r="14.5" fill="none" stroke="#10b981" strokeOpacity="0.55" strokeWidth="1.1" />
      <circle cx="16" cy="16" r="10.5" fill="none" stroke="#f59e0b" strokeOpacity="0.7" strokeWidth="1.1" strokeDasharray="2.2 2.4" />
      <circle cx="16" cy="16" r="6.5" fill="url(#brand-core)" />
      <circle cx="16" cy="16" r="2.4" fill="#fff5f7" />
      <path d="M1.5 16 H6.5" stroke="#38bdf8" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  );
}

type DotTone = "live" | "fallback" | "idle";

const DOT_CLASS: Record<DotTone, string> = {
  live: "bg-safe shadow-[0_0_6px_rgba(16,185,129,0.9)]",
  fallback: "bg-gate",
  idle: "bg-ink-faint",
};

interface AdapterStatus {
  name: string;
  value: string;
  tone: DotTone;
  title: string;
}

/** One segmented capsule for all three adapters: what actually ran on the last request. */
function AdapterStatusCluster({ items }: { items: AdapterStatus[] }) {
  return (
    <ul
      aria-label="Adapter provenance"
      className="grid w-full grid-cols-3 overflow-hidden rounded-[10px] border border-line bg-rail shadow-[inset_0_1px_0_rgba(255,255,255,0.04)] sm:inline-flex sm:w-auto"
    >
      {items.map((item, index) => (
        <li
          key={item.name}
          title={item.title}
          className={`flex min-w-0 flex-col gap-0.5 px-2.5 py-1.5 sm:flex-row sm:items-center sm:gap-2 sm:px-3 ${
            index > 0 ? "border-l border-line" : ""
          }`}
        >
          <span className="flex items-center gap-1.5 text-[12px] font-medium text-ink">
            <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${DOT_CLASS[item.tone]}`} />
            {item.name}
          </span>
          <span className="truncate font-mono text-[10.5px] text-ink-muted sm:max-w-[150px]">{item.value}</span>
        </li>
      ))}
    </ul>
  );
}

function TelemetryCell({
  label,
  children,
  footer,
  meter,
}: {
  label: string;
  children: React.ReactNode;
  footer: React.ReactNode;
  meter?: { pct: number; color: string };
}) {
  return (
    <div className="relative flex min-w-0 flex-col justify-between gap-1 bg-panel px-4 pt-2.5 pb-3 shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]">
      <p className="label">{label}</p>
      <div className="flex min-w-0 items-baseline gap-2">{children}</div>
      <div className="line-clamp-2 text-[12px] leading-snug text-ink-muted tabular-nums xl:truncate">{footer}</div>
      {meter && (
        <span aria-hidden="true" className="absolute inset-x-0 bottom-0 h-[2px] bg-white/[0.05]">
          <span className="block h-full" style={{ width: `${meter.pct}%`, backgroundColor: meter.color }} />
        </span>
      )}
    </div>
  );
}

const BIG = "font-[family-name:var(--font-display)] text-[32px] leading-none font-semibold tabular-nums";

function Delta({ value, unit }: { value: number; unit: string }) {
  const down = value < 0;
  return (
    <span className={down ? "text-emerald-400" : "text-rose-400"}>
      {down ? "▼" : "▲"} {down ? "−" : "+"}
      {Math.abs(value)} {unit}
    </span>
  );
}

function TelemetryBar({ data, previous }: { data: AnalyzeResponse; previous: PreviousRun | null }) {
  const { analysis, policy } = data;
  const { minCut } = analysis;
  const cross = analysis.attackPaths.filter((p) => p.kind === "cross_server_trifecta").length;
  const single = analysis.attackPaths.length - cross;
  const scoreDelta = previous ? analysis.blastRadiusScore - previous.score : 0;
  const pathDelta = previous ? analysis.totalAttackPaths - previous.paths : 0;
  const gates = minCut.checkpoints.length;
  const toolLevel = useMemo(() => toolLevelFriction(analysis), [analysis]);
  const score = analysis.blastRadiusScore;
  const scoreColor = score >= 60 ? "#f43f5e" : score >= 30 ? "#f59e0b" : "#10b981";
  const safeAfter = policy.totalLethalPathsAfter === 0;
  const gateNames = minCut.checkpoints.map((c) => c.serverName).join(", ");

  return (
    <section
      aria-label="Stack telemetry"
      className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line xl:grid-cols-4"
    >
      <TelemetryCell
        label="Blast radius score"
        meter={{ pct: Math.max(2, Math.min(100, score)), color: scoreColor }}
        footer={
          previous && scoreDelta !== 0 ? (
            <>
              <Delta value={scoreDelta} unit="" /> from {previous.score} {previous.grade}
            </>
          ) : (
            "0 is isolated, 100 is a full trifecta"
          )
        }
      >
        <span className={`${BIG} ${gradeTextClass(analysis.riskGrade)}`}>{score}</span>
        <span className="text-[13px] text-ink-faint">/100</span>
        <span className={`ml-auto font-[family-name:var(--font-display)] text-[15px] font-bold tracking-wide ${gradeTextClass(analysis.riskGrade)}`}>
          {analysis.riskGrade}
        </span>
      </TelemetryCell>

      <TelemetryCell
        label="Lethal trifecta paths"
        footer={
          previous && pathDelta !== 0 ? (
            <>
              <Delta value={pathDelta} unit="chains" /> from {previous.paths}
            </>
          ) : analysis.totalAttackPaths > 0 ? (
            <>
              {cross} cross-server, {single} single-server{analysis.attackPathsTruncated ? " (top shown)" : ""}
            </>
          ) : (
            "No complete untrusted → private → sink chain"
          )
        }
      >
        <span className={`${BIG} ${analysis.totalAttackPaths > 0 ? "text-rose-400" : "text-emerald-400"}`}>
          {analysis.totalAttackPaths}
        </span>
        <span className="text-[13px] text-ink-faint">chains</span>
      </TelemetryCell>

      <TelemetryCell
        label="Min-Cut human gates"
        footer={
          gates === 0 ? (
            "No gate required"
          ) : toolLevel ? (
            <span title="Claude Code permissions.ask rules generated from the Min-Cut, compared with asking on every tool">
              {toolLevel.asked} of {toolLevel.total} tools ask ·{" "}
              <span className="text-amber-300">{toolLevel.reductionPct}% fewer prompts</span>
            </span>
          ) : (
            <>
              vs {minCut.naivePromptCount} naive prompts ·{" "}
              <span className="text-amber-300">{minCut.frictionReductionPct}% fewer prompts</span>
            </>
          )
        }
      >
        <span className={`${BIG} text-amber-300`}>{gates}</span>
        <span translate="no" className="min-w-0 truncate font-mono text-[12px] text-ink-muted" title={gateNames}>
          {gates > 0 ? gateNames : "gates"}
        </span>
      </TelemetryCell>

      <TelemetryCell
        label="Post-policy posture"
        footer={<span title={`Solver: ${minCut.algorithm}`}>{minCut.coveragePct}% of chains severed by the Min-Cut</span>}
      >
        <span
          className={`font-[family-name:var(--font-display)] text-[26px] leading-none font-semibold tracking-wide ${
            safeAfter ? "text-emerald-400" : "text-rose-400"
          }`}
        >
          {policy.riskGradeAfter}
        </span>
        <span className="text-[13px] text-ink-muted tabular-nums">· {policy.totalLethalPathsAfter} active chains</span>
      </TelemetryCell>
    </section>
  );
}

function CommandCenterSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-busy="true">
      <div className="grid h-[82px] grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="animate-pulse bg-panel" />
        ))}
      </div>
      <div className="surface-stage flex h-[480px] items-center justify-center gap-2.5 px-6 text-center text-[13px] text-ink-muted">
        <Spinner className="text-probe" /> Enriching servers via Wellknown, enumerating Lethal Trifecta paths and solving
        the Min-Cut…
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------------------------------------- */


export function Workbench({
  presets,
  initialCapabilities,
  initialAnalysis = null,
}: {
  presets: PresetStack[];
  initialCapabilities: AdapterCapabilityStatus;
  initialAnalysis?: InitialAnalysis | null;
}) {
  const firstPreset = presets[0];
  const [editorText, setEditorText] = useState(() => (firstPreset ? prettyConfig(firstPreset.config) : ""));
  const [activePresetId, setActivePresetId] = useState<string | null>(firstPreset?.id ?? null);
  const [stackId, setStackId] = useState(firstPreset?.id ?? "custom-stack");
  const [enrich, setEnrich] = useState(true);

  const [data, setData] = useState<AnalyzeResponse | null>(initialAnalysis?.data ?? null);
  const [cachedAt, setCachedAt] = useState<string | null>(initialAnalysis?.cachedAt ?? null);
  const [refreshing, setRefreshing] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [previous, setPrevious] = useState<PreviousRun | null>(null);
  const [capabilities, setCapabilities] = useState(initialAnalysis?.data.capabilities ?? initialCapabilities);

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

      const background = opts.background === true;
      if (background) {
        setRefreshing(true);
      } else {
        setAnalyzing(true);
        setAnalyzeError(null);
        setNotice(null);
      }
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
          if (!background) setAnalyzeError(await readApiError(res, `Analysis failed (HTTP ${res.status}).`));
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
        // A background refresh of the same stack never downgrades a live Gemini summary already on screen
        // (it was written live for this stack) to the template because Gemini was slow this time.
        const keepLiveNarrative =
          background && before?.narrative?.mode === "gemini_live" && body.narrative?.mode !== "gemini_live";
        setData(keepLiveNarrative && before ? { ...body, narrative: before.narrative } : body);
        setCapabilities(body.capabilities);
        setCachedAt(null);
        if (!background) {
          setSelectedServerId(null);
          setMode("before");
        }
        if (opts.notice) setNotice(opts.notice);
      } catch (err) {
        if (controller.signal.aborted || background) return;
        setAnalyzeError(err instanceof Error ? `Network error: ${err.message}` : "Network error.");
      } finally {
        if (background) setRefreshing(false);
        if (analyzeAbort.current === controller) {
          analyzeAbort.current = null;
          if (!background) setAnalyzing(false);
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
    // With a cached live result on screen, refresh it quietly instead of showing a loading state.
    void runAnalyze(prettyConfig(firstPreset.config), true, {
      stackId: firstPreset.id,
      compare: false,
      background: initialAnalysis !== null,
    });
  }, [firstPreset, runAnalyze, initialAnalysis]);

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

  // Linear-style shortcuts: B / A flip the policy view, Escape clears the inspected node.
  const hasData = data !== null;
  useEffect(() => {
    if (!hasData || connectOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
      ) {
        return;
      }
      const key = event.key.toLowerCase();
      if (key === "b") setMode("before");
      else if (key === "a") setMode("after");
      else if (key === "escape") setSelectedServerId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [hasData, connectOpen]);

  /* Adapter badges reflect what actually happened on the last run, not just configuration. */
  const enrichedCount = data?.analysis.servers.filter((s) => s.wellknown?.dataSource === "wellknown_live").length ?? 0;
  const wkBadge: { value: string; tone: DotTone } = !data
    ? { value: capabilities.wellknown.mode, tone: "idle" }
    : enrichedCount > 0
      ? { value: `live, ${enrichedCount} enriched`, tone: "live" }
      : data.saferAlternatives.some((g) => g.dataSource === "wellknown_live")
        ? { value: "live, resolve", tone: "live" }
        : { value: "fallback", tone: "fallback" };
  const sandBadge: { value: string; tone: DotTone } = sim
    ? sim.receipt.executionMode === "sandcovery_live"
      ? { value: "live, teardown ✓", tone: "live" }
      : { value: "deterministic fallback", tone: "fallback" }
    : capabilities.sandcovery.configured
      ? { value: "ready", tone: "live" }
      : { value: "fallback", tone: "fallback" };
  const narrativeMode = data?.narrative?.mode ?? capabilities.gemini.narrativeMode;
  const geminiBadge: { value: string; tone: DotTone } =
    narrativeMode === "gemini_live"
      ? { value: "live", tone: "live" }
      : {
          value: data?.narrative?.fallbackReason ? `template, ${data.narrative.fallbackReason}` : "template",
          tone: "fallback",
        };
  const adapterItems: AdapterStatus[] = [
    {
      name: "Wellknown",
      ...wkBadge,
      title: `Wellknown: ${capabilities.wellknown.mode}, ${capabilities.wellknown.rateLimitPerMin} req/min`,
    },
    {
      name: "Sandcovery",
      ...sandBadge,
      title: `Sandcovery: ${capabilities.sandcovery.sandboxSlug}, TTL ${capabilities.sandcovery.ttlSeconds}s`,
    },
    {
      name: "Gemini",
      ...geminiBadge,
      title: `Gemini: ${capabilities.gemini.model}${data?.narrative?.fallbackReason ? `, fallback: ${data.narrative.fallbackReason}` : ""}`,
    },
  ];

  const selectedServer = data?.analysis.servers.find((s) => s.id === selectedServerId) ?? null;

  return (
    <div className="mx-auto flex min-h-screen max-w-[1600px] flex-col gap-3.5 overflow-x-clip px-4 pt-2.5 pb-4 lg:px-6">
      <a
        href="#main-workbench"
        className="sr-only rounded-md bg-panel-raised px-3 py-2 text-[13px] font-medium text-ink focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50"
      >
        Skip to workbench
      </a>

      <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2.5 border-b border-line pb-2.5">
        <div className="flex min-w-0 items-center gap-3">
          <BrandMark />
          <div className="min-w-0">
            <h1
              translate="no"
              className="font-[family-name:var(--font-display)] text-[22px] leading-none font-semibold tracking-[0.01em] text-ink"
            >
              Blast<span className="text-[#f43f5e]">Radius</span>
            </h1>
            <p className="mt-1 text-[12.5px] leading-tight text-ink-muted sm:truncate">
              Compositional multi-MCP attack simulator &amp; Min-Cut oversight
            </p>
          </div>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
          <AdapterStatusCluster items={adapterItems} />
          <button
            type="button"
            onClick={() => setConnectOpen(true)}
            className="surface-specular inline-flex h-[38px] items-center gap-2 rounded-[10px] border border-safe/45 bg-[linear-gradient(180deg,rgba(16,185,129,0.16),rgba(16,185,129,0.06))] px-3 text-[13px] font-semibold text-emerald-100 transition-colors hover:border-safe/70 hover:bg-safe/20"
          >
            <Plug aria-hidden="true" className="size-4 text-emerald-300" />
            Connect MCP
            <code translate="no" className="rounded-[5px] border border-safe/30 bg-black/30 px-1.5 py-px font-mono text-[11px] text-emerald-300">
              /api/mcp
            </code>
          </button>
        </div>
      </header>

      <main
        id="main-workbench"
        tabIndex={-1}
        className="grid flex-1 grid-cols-1 gap-4 focus:outline-none lg:grid-cols-[340px_minmax(0,1fr)] xl:grid-cols-[372px_minmax(0,1fr)]"
      >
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
              <div role="alert" className="surface-stage flex h-64 items-center justify-center px-6 text-center text-[13px] text-rose-300">
                {analyzeError}
              </div>
            ) : (
              <CommandCenterSkeleton />
            )
          ) : (
            <>
              <TelemetryBar data={data} previous={previous} />

              <section aria-labelledby="graph-title" className="surface-stage flex flex-col gap-3 p-3.5">
                <SectionTitle
                  id="graph-title"
                  title="Compositional Attack Graph"
                  aside={
                    <div className="flex flex-wrap items-center gap-2">
                      {cachedAt && (
                        <span
                          className="inline-flex items-center gap-1.5 text-[12px] text-ink-faint"
                          title="Live result computed on the server for the first screen; a fresh analysis replaces it."
                        >
                          {refreshing && <Spinner className="size-3 text-probe" />}
                          Live result from {UTC_TIME.format(new Date(cachedAt))} UTC{refreshing ? ", refreshing…" : ""}
                        </span>
                      )}
                      {analyzing && <Spinner className="text-amber-300" />}
                      <Pill>
                        <span translate="no">{data.analysis.stackId}</span>
                      </Pill>
                      <Pill>{data.analysis.servers.length} servers</Pill>
                    </div>
                  }
                />
                <AttackGraph
                  key={data.analysis.stackId}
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

      <footer className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-line pt-3 text-[12px] text-ink-faint">
        <span>
          Every result carries its provenance, <span className="font-mono text-[11px]">*_live</span> or fallback. Nothing
          simulated is shown as live.
        </span>
        <span>Built for Agent Stack 48, Track 02, with Wellknown and Sandcovery.</span>
      </footer>

      <ConnectMcpModal open={connectOpen} onClose={closeConnect} />
    </div>
  );
}
