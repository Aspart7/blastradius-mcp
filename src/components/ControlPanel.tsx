"use client";

import { AlertTriangle, Plus, Radar, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { RegistryInsightsCard } from "@/components/RegistryInsightsCard";
import { Pill, SectionTitle, Spinner } from "@/components/ui";
import { readApiError, type WellknownSearchCandidate, type WellknownSearchResponse } from "@/components/types";
import type { PresetStack } from "@/lib/engine/types";

const MAX_CONFIG_BYTES = 65_536;

function presetTone(badge: string): "leak" | "safe" | "live" {
  if (/^SAFE/i.test(badge)) return "safe";
  return /^LIVE/i.test(badge) ? "live" : "leak";
}

const PRESET_TONE_CLASS = {
  safe: {
    active: "border-safe/45 bg-safe/[0.06]",
    badge: "text-emerald-400",
    bar: "bg-safe shadow-[0_0_10px_rgba(16,185,129,0.85)]",
  },
  live: {
    active: "border-sky-400/45 bg-sky-400/[0.06]",
    badge: "text-sky-400",
    bar: "bg-sky-400 shadow-[0_0_10px_rgba(56,189,248,0.85)]",
  },
  leak: {
    active: "border-leak/45 bg-leak/[0.06]",
    badge: "text-rose-400",
    bar: "bg-leak shadow-[0_0_10px_rgba(244,63,94,0.85)]",
  },
} as const;

function WellknownSearch({
  onAdd,
  disabled,
}: {
  onAdd: (candidate: WellknownSearchCandidate) => void;
  disabled: boolean;
}) {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<WellknownSearchResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const q = query.trim();
    if (q.length < 2) return;
    const controller = new AbortController();
    const timer = setTimeout(async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`/api/wellknown/search?q=${encodeURIComponent(q)}&limit=6`, {
          signal: controller.signal,
        });
        if (!res.ok) {
          setError(await readApiError(res, `Search failed (HTTP ${res.status}).`));
          return;
        }
        setResults((await res.json()) as WellknownSearchResponse);
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : "Search failed.");
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 450);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query]);

  const showResults = query.trim().length >= 2 && results !== null;

  return (
    <div className="flex flex-col gap-2">
      <label className="relative block">
        <span className="sr-only">Search the Wellknown registry</span>
        <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-ink-faint" />
        <input
          type="search"
          name="wellknown-search"
          autoComplete="off"
          spellCheck={false}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search live MCP servers (e.g. slack, postgres)…"
          maxLength={120}
          className="w-full rounded-lg border border-line-strong bg-well py-2 pr-8 pl-8 text-[13px] text-ink transition-colors placeholder:text-ink-faint focus:border-probe/60 focus:outline-none focus-visible:outline-none"
        />
        {loading && <Spinner className="absolute top-1/2 right-2.5 -translate-y-1/2 text-probe" />}
      </label>

      {error && <p role="alert" className="text-[12px] text-rose-300">{error}</p>}

      {showResults && (
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[12px] text-ink-faint tabular-nums">
              {results.candidates.length} result{results.candidates.length === 1 ? "" : "s"}
            </span>
            <Pill tone={results.dataSource === "wellknown_live" ? "safe" : "gate"}>
              {results.dataSource === "wellknown_live" ? "● wellknown_live" : "local_catalog_fallback"}
            </Pill>
          </div>
          {results.candidates.length === 0 && (
            <p className="text-[12px] text-ink-muted">
              {results.error ? `Wellknown unavailable: ${results.error}` : "No matching servers."}
            </p>
          )}
          <ul className="scroll-thin flex max-h-72 flex-col gap-1.5 overflow-y-auto pr-1">
            {results.candidates.map((candidate) => (
              <li key={candidate.id} className="surface-well px-2.5 py-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p translate="no" className="truncate text-[13px] font-semibold text-ink" title={candidate.name}>
                      {candidate.name}
                    </p>
                    <p translate="no" className="truncate font-mono text-[11px] text-ink-faint">
                      @{candidate.handle}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => onAdd(candidate)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-md border border-probe/45 bg-probe/10 px-2 py-1 text-[12px] font-semibold text-sky-200 transition-colors hover:bg-probe/20 disabled:opacity-50"
                  >
                    <Plus aria-hidden="true" className="size-3.5" /> Add to Stack
                  </button>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  <Pill tone={candidate.status === "live" ? "safe" : "neutral"}>{candidate.status}</Pill>
                  <Pill tone={candidate.claimVerified ? "safe" : "neutral"}>
                    {candidate.claimVerified ? "verified" : "unverified"}
                  </Pill>
                  {candidate.capabilities.slice(0, 3).map((cap) => (
                    <Pill key={cap}>{cap}</Pill>
                  ))}
                  {candidate.capabilities.length > 3 && <Pill>+{candidate.capabilities.length - 3}</Pill>}
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export interface ControlPanelProps {
  presets: PresetStack[];
  activePresetId: string | null;
  onSelectPreset: (preset: PresetStack) => void;
  editorText: string;
  onEditorChange: (text: string) => void;
  enrich: boolean;
  onEnrichChange: (value: boolean) => void;
  onAnalyze: () => void;
  onAddWellknown: (candidate: WellknownSearchCandidate) => void;
  analyzing: boolean;
  error: string | null;
  warnings: string[];
  notice: string | null;
}

export function ControlPanel(props: ControlPanelProps) {
  const {
    presets,
    activePresetId,
    onSelectPreset,
    editorText,
    onEditorChange,
    enrich,
    onEnrichChange,
    onAnalyze,
    onAddWellknown,
    analyzing,
    error,
    warnings,
    notice,
  } = props;
  const bytes = new TextEncoder().encode(editorText).length;
  const overLimit = bytes > MAX_CONFIG_BYTES;

  return (
    <aside className="flex min-w-0 flex-col gap-4">
      <section aria-labelledby="presets-title" className="surface-stage flex flex-col gap-2.5 p-3.5">
        <SectionTitle id="presets-title" title="Stack presets" description="One click loads a real stack and analyzes it live." />
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-1">
          {presets.map((preset) => {
            const active = preset.id === activePresetId;
            const tone = PRESET_TONE_CLASS[presetTone(preset.badge)];
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset)}
                disabled={analyzing}
                aria-pressed={active}
                title={preset.description}
                className={`relative flex min-w-0 flex-col gap-0.5 overflow-hidden rounded-[10px] border py-2 pr-3 pl-3.5 text-left transition-colors disabled:cursor-wait ${
                  active ? tone.active : "border-line bg-rail hover:border-line-strong hover:bg-panel-raised"
                }`}
              >
                {active && <span aria-hidden="true" className={`absolute top-2 bottom-2 left-0 w-[2.5px] rounded-r-full ${tone.bar}`} />}
                <span className="flex min-w-0 items-center justify-between gap-2">
                  <span className={`truncate font-mono text-[10px] font-medium tracking-[0.04em] ${tone.badge}`}>{preset.badge}</span>
                  <span className="shrink-0 text-[11.5px] text-ink-faint tabular-nums">
                    {Object.keys(preset.config.mcpServers).length} servers
                  </span>
                </span>
                <span className="truncate text-[13.5px] font-semibold text-ink">{preset.name}</span>
                <span className="line-clamp-1 text-[12px] leading-snug text-ink-muted">{preset.description}</span>
              </button>
            );
          })}
        </div>
      </section>

      <section aria-labelledby="registry-title" className="surface-stage flex flex-col gap-2.5 p-3.5">
        <SectionTitle
          id="registry-title"
          title="Wellknown live registry"
          aside={<Radar aria-hidden="true" className="size-4 text-probe" />}
        />
        <WellknownSearch onAdd={onAddWellknown} disabled={analyzing} />
        <RegistryInsightsCard />
      </section>

      <section aria-labelledby="editor-title" className="surface-stage flex flex-col gap-3 p-3.5">
        <SectionTitle
          id="editor-title"
          title="mcp.json"
          aside={
            <span className={`text-[12px] tabular-nums ${overLimit ? "text-rose-400" : "text-ink-faint"}`}>
              {(bytes / 1024).toFixed(1)} / 64 KB
            </span>
          }
        />
        <textarea
          value={editorText}
          onChange={(e) => onEditorChange(e.target.value)}
          name="mcp-json"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          aria-label="mcp.json editor"
          className="scroll-thin h-52 min-h-[160px] w-full resize-y rounded-lg border border-line bg-[#05070c] p-3 font-mono text-[11.5px] leading-relaxed text-ink transition-colors focus:border-probe/60 focus:outline-none focus-visible:outline-none lg:h-[400px]"
        />
        <p className="text-[12px] leading-snug text-ink-faint">
          Env values and inline secrets are stripped on the server; only key names are analyzed. Nothing is stored.
        </p>

        <label className="flex cursor-pointer items-center gap-2 text-[13px] text-ink">
          <input
            type="checkbox"
            checked={enrich}
            onChange={(e) => onEnrichChange(e.target.checked)}
            className="size-3.5 accent-sky-400"
          />
          Enrich via Wellknown
          <span className="text-[12px] text-ink-faint">(declared vs observed)</span>
        </label>

        <button
          type="button"
          onClick={onAnalyze}
          disabled={analyzing || overLimit}
          className="surface-specular inline-flex items-center justify-center gap-2 rounded-lg border border-gate/55 bg-[linear-gradient(180deg,rgba(245,158,11,0.22),rgba(245,158,11,0.1))] px-3 py-2 text-[13.5px] font-semibold text-amber-50 transition-colors hover:border-gate/80 hover:bg-gate/25 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {analyzing ? <Spinner /> : null}
          {analyzing ? "Analyzing…" : "Analyze Blast Radius"}
        </button>

        {notice && !error && (
          <p role="status" className="rounded-lg border border-safe/35 bg-safe/10 px-2.5 py-1.5 text-[12px] text-emerald-200">
            {notice}
          </p>
        )}
        {error && (
          <p role="alert" className="rounded-lg border border-leak/45 bg-leak/10 px-2.5 py-1.5 text-[12.5px] text-rose-200">
            {error}
          </p>
        )}
        {warnings.length > 0 && (
          <ul className="flex flex-col gap-1">
            {warnings.map((warning) => (
              <li key={warning} className="flex gap-1.5 rounded-lg border border-gate/35 bg-gate/10 px-2.5 py-1.5 text-[12px] text-amber-100">
                <AlertTriangle aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-amber-300" />
                {warning}
              </li>
            ))}
          </ul>
        )}
      </section>
    </aside>
  );
}