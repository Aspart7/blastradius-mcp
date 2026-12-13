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
  safe: { active: "border-safe/60 bg-safe/5", badge: "text-emerald-400" },
  live: { active: "border-sky-400/60 bg-sky-400/5", badge: "text-sky-400" },
  leak: { active: "border-leak/60 bg-leak/5", badge: "text-rose-400" },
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
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-ink-faint" />
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search live MCP servers (e.g. slack, postgres)"
          maxLength={120}
          className="w-full rounded-md border border-line-strong bg-canvas py-2 pr-8 pl-8 text-[12.5px] text-ink placeholder:text-ink-faint focus:border-probe/60 focus:outline-none"
        />
        {loading && <Spinner className="absolute top-1/2 right-2.5 -translate-y-1/2 text-probe" />}
      </label>

      {error && <p className="font-mono text-[11px] text-rose-300">{error}</p>}

      {showResults && (
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[10.5px] text-ink-faint">{results.candidates.length} result(s)</span>
            <Pill tone={results.dataSource === "wellknown_live" ? "safe" : "gate"}>
              {results.dataSource === "wellknown_live" ? "● wellknown_live" : "local_catalog_fallback"}
            </Pill>
          </div>
          {results.candidates.length === 0 && (
            <p className="font-mono text-[11px] text-ink-muted">
              {results.error ? `Wellknown unavailable: ${results.error}` : "No matching servers."}
            </p>
          )}
          <ul className="scroll-thin flex max-h-72 flex-col gap-1.5 overflow-y-auto pr-1">
            {results.candidates.map((candidate) => (
              <li key={candidate.id} className="rounded-md border border-line bg-canvas/70 px-2.5 py-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-[12.5px] font-semibold text-ink" title={candidate.name}>
                      {candidate.name}
                    </p>
                    <p className="truncate font-mono text-[10.5px] text-ink-faint">@{candidate.handle}</p>
                  </div>
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => onAdd(candidate)}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-probe/50 bg-probe/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-300 transition hover:bg-probe/20 disabled:opacity-50"
                  >
                    <Plus className="size-3" /> Add to Stack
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
      <section className="panel flex flex-col gap-3 p-4">
        <SectionTitle index="01" title="1-Click Stack Presets" />
        <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-1">
          {presets.map((preset) => {
            const active = preset.id === activePresetId;
            const tone = presetTone(preset.badge);
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset)}
                disabled={analyzing}
                aria-pressed={active}
                className={`group flex min-w-0 flex-col gap-1 rounded-lg border p-3 text-left transition disabled:cursor-wait ${
                  active ? PRESET_TONE_CLASS[tone].active : "border-line bg-canvas/50 hover:border-line-strong"
                }`}
              >
                <span className={`font-mono text-[10px] font-semibold tracking-wide ${PRESET_TONE_CLASS[tone].badge}`}>
                  {preset.badge}
                </span>
                <span className="text-[13px] font-semibold text-ink">{preset.name}</span>
                <span className="line-clamp-2 text-[11.5px] leading-snug text-ink-muted">{preset.description}</span>
                <span className="font-mono text-[10.5px] text-ink-faint">
                  {Object.keys(preset.config.mcpServers).length} servers
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="panel flex flex-col gap-3 p-4">
        <SectionTitle
          index="02"
          title="Wellknown Live Registry"
          aside={<Radar className="size-4 text-probe" aria-hidden />}
        />
        <WellknownSearch onAdd={onAddWellknown} disabled={analyzing} />
        <RegistryInsightsCard />
      </section>

      <section className="panel flex flex-col gap-3 p-4">
        <SectionTitle
          index="03"
          title="mcp.json"
          aside={
            <span className={`font-mono text-[10.5px] ${overLimit ? "text-rose-400" : "text-ink-faint"}`}>
              {(bytes / 1024).toFixed(1)} / 64 KB
            </span>
          }
        />
        <textarea
          value={editorText}
          onChange={(e) => onEditorChange(e.target.value)}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          aria-label="mcp.json editor"
          className="scroll-thin h-52 min-h-[160px] w-full lg:h-[400px] resize-y rounded-md border border-line-strong bg-[#04060a] p-3 font-mono text-[11.5px] leading-relaxed text-ink focus:border-probe/60 focus:outline-none"
        />
        <p className="font-mono text-[10.5px] text-ink-faint">
          Env values and inline secrets are stripped server-side; only key names are analyzed. Nothing is stored.
        </p>

        <label className="flex cursor-pointer items-center gap-2 text-[12.5px] text-ink">
          <input
            type="checkbox"
            checked={enrich}
            onChange={(e) => onEnrichChange(e.target.checked)}
            className="size-3.5 accent-sky-400"
          />
          Enrich via Wellknown
          <span className="font-mono text-[10.5px] text-ink-faint">(declared vs observed)</span>
        </label>

        <button
          type="button"
          onClick={onAnalyze}
          disabled={analyzing || overLimit}
          className="inline-flex items-center justify-center gap-2 rounded-md border border-gate/60 bg-gate/15 px-3 py-2 text-[13px] font-semibold text-amber-100 transition hover:bg-gate/25 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {analyzing ? <Spinner /> : null}
          {analyzing ? "Analyzing…" : "Analyze Blast Radius"}
        </button>

        {notice && !error && (
          <p className="rounded border border-safe/40 bg-safe/10 px-2.5 py-1.5 font-mono text-[11px] text-emerald-300">{notice}</p>
        )}
        {error && (
          <p role="alert" className="rounded border border-leak/50 bg-leak/10 px-2.5 py-1.5 font-mono text-[11.5px] text-rose-300">
            {error}
          </p>
        )}
        {warnings.length > 0 && (
          <ul className="flex flex-col gap-1">
            {warnings.map((warning) => (
              <li key={warning} className="flex gap-1.5 rounded border border-gate/40 bg-gate/10 px-2.5 py-1.5 text-[11.5px] text-amber-200">
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                {warning}
              </li>
            ))}
          </ul>
        )}
      </section>
    </aside>
  );
}
