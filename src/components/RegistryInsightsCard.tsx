import insightsJson from "@/data/registry-insights.json";
import type { RegistryInsights } from "@/lib/registry/insights";

const insights = insightsJson as RegistryInsights;

function pct(value: number): string {
  const p = value * 100;
  return `${p < 10 ? Number(p.toFixed(1)) : Math.round(p)}%`;
}

/** Static snapshot of `npm run scan:registry` over live Wellknown MCP servers. */
export function RegistryInsightsCard() {
  const rows: Array<{ share: number; label: string; tone: string; bar: string }> = [
    {
      share: insights.evidence.singleServerTrifecta,
      label: "are a full trifecta alone",
      tone: "text-rose-400",
      bar: "bg-leak/80",
    },
    {
      share: insights.evidence.lethalPairs,
      label: "of random pairs are lethal together",
      tone: "text-amber-300",
      bar: "bg-gate/85",
    },
    {
      share: insights.evidence.lethalFourServerStacks,
      label: "of random 4-server stacks hold a lethal path",
      tone: "text-rose-400",
      bar: "bg-leak",
    },
  ];
  return (
    <div className="surface-well p-3">
      <p className="text-[12.5px] font-medium text-ink">
        Registry reality check{" "}
        <span className="font-normal text-ink-faint">({insights.source.sampleSize} live MCP servers)</span>
      </p>
      <ul className="mt-2.5 flex flex-col gap-2">
        {rows.map((row) => (
          <li key={row.label} className="grid grid-cols-[48px_minmax(0,1fr)] items-baseline gap-x-2.5">
            <span className={`text-right font-[family-name:var(--font-display)] text-[17px] leading-none font-semibold tabular-nums ${row.tone}`}>
              {pct(row.share)}
            </span>
            <span className="min-w-0">
              <span className="block text-[12px] leading-snug text-ink-muted">{row.label}</span>
              <span aria-hidden="true" className="mt-1 block h-[3px] rounded-full bg-white/[0.06]">
                <span className={`block h-full rounded-full ${row.bar}`} style={{ width: `${Math.max(1.5, row.share * 100)}%` }} />
              </span>
            </span>
          </li>
        ))}
      </ul>
      <p className="mt-2.5 text-[11.5px] leading-snug text-ink-faint">
        Same engine, sampled from {insights.source.populationSize.toLocaleString("en-US")} live servers on Wellknown on{" "}
        {insights.generatedAt.slice(0, 10)}. Static capability analysis,{" "}
        <a
          href="https://github.com/Aspart7/blastradius-mcp#registry-scan"
          target="_blank"
          rel="noopener noreferrer"
          className="underline decoration-dotted underline-offset-2 transition-colors hover:text-ink"
        >
          see the method
        </a>
        .
      </p>
    </div>
  );
}