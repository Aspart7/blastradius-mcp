import insightsJson from "@/data/registry-insights.json";
import type { RegistryInsights } from "@/lib/registry/insights";

const insights = insightsJson as RegistryInsights;

function pct(value: number): string {
  const p = value * 100;
  return `${p < 10 ? Number(p.toFixed(1)) : Math.round(p)}%`;
}

/** Static snapshot of `npm run scan:registry` over live Wellknown MCP servers. */
export function RegistryInsightsCard() {
  const rows: Array<{ value: string; label: string; tone: string }> = [
    { value: pct(insights.evidence.singleServerTrifecta), label: "are a full trifecta alone", tone: "text-rose-400" },
    { value: pct(insights.evidence.lethalPairs), label: "of random pairs are lethal together", tone: "text-amber-300" },
    {
      value: pct(insights.evidence.lethalFourServerStacks),
      label: "of random 4-server stacks hold a lethal path",
      tone: "text-rose-400",
    },
  ];
  return (
    <div className="rounded-md border border-line bg-canvas/60 p-3">
      <p className="eyebrow !text-ink-muted">
        Registry reality check · {insights.source.sampleSize} live MCP servers
      </p>
      <ul className="mt-2 flex flex-col gap-1.5">
        {rows.map((row) => (
          <li key={row.label} className="flex items-baseline gap-2">
            <span className={`w-14 shrink-0 text-right font-mono text-[15px] font-semibold tabular-nums ${row.tone}`}>
              {row.value}
            </span>
            <span className="text-[12px] leading-snug text-ink-muted">{row.label}</span>
          </li>
        ))}
      </ul>
      <p className="mt-2 font-mono text-[10.5px] leading-snug text-ink-faint">
        Same engine, sampled from {insights.source.populationSize.toLocaleString("en-US")} live servers on Wellknown ·{" "}
        {insights.generatedAt.slice(0, 10)} · static capability analysis ·{" "}
        <a
          href="https://github.com/Aspart7/blastradius-mcp#registry-scan"
          target="_blank"
          rel="noopener noreferrer"
          className="underline decoration-dotted underline-offset-2 hover:text-ink"
        >
          method
        </a>
      </p>
    </div>
  );
}
