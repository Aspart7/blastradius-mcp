import { getPublicCapabilities } from "@/lib/config/env";
import { PRESET_STACKS } from "@/lib/presets/stacks";

export const dynamic = "force-dynamic";

export default function HomePage() {
  const capabilities = getPublicCapabilities();

  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col gap-8 px-6 py-12">
      <header className="flex flex-col gap-4 border-b border-slate-800 pb-8">
        <div className="flex flex-wrap items-center gap-2 text-xs font-medium tracking-wide uppercase">
          <span className="rounded-full border border-rose-500/40 bg-rose-500/10 px-3 py-1 text-rose-300">
            BlastRadius v0.1
          </span>
          <span className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-slate-300">
            Track 02 · Multi-MCP Security Toolkit
          </span>
        </div>

        <h1 className="text-3xl font-semibold tracking-tight text-slate-50 sm:text-4xl">
          Compositional Multi-MCP Attack Simulator &amp; Min-Cut Human Oversight
        </h1>
        <p className="max-w-3xl text-base leading-relaxed text-slate-300">
          Individually safe MCP servers become dangerous when combined in one agent context.
          BlastRadius detects cross-server{" "}
          <span className="font-medium text-rose-300">Lethal Trifecta</span> chains (
          <code className="rounded bg-slate-800 px-1.5 py-0.5 text-xs">
            Untrusted Input → Private Data → External Sink
          </code>
          ), computes the exact minimum human checkpoints to cut 100% of exfiltration paths, and
          validates fixes with ephemeral Sandcovery canary simulations.
        </p>
      </header>

      <section className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Wellknown Registry</p>
          <p className="mt-1 text-lg font-medium text-emerald-300">
            {capabilities.wellknown.mode === "authenticated" ? "Authenticated Live" : "Anonymous Live"}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {capabilities.wellknown.rateLimitPerMin} req/min · {capabilities.wellknown.baseUrl}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Sandcovery Sandbox</p>
          <p
            className={`mt-1 text-lg font-medium ${
              capabilities.sandcovery.configured ? "text-emerald-300" : "text-amber-300"
            }`}
          >
            {capabilities.sandcovery.configured ? "Sandcovery Live" : "Deterministic Fallback"}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {capabilities.sandcovery.configured
              ? `${capabilities.sandcovery.sandboxSlug} (TTL ${capabilities.sandcovery.ttlSeconds}s)`
              : "Add SANDCOVERY_API_KEY in .env.local for live sandboxes"}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Narrative Layer</p>
          <p
            className={`mt-1 text-lg font-medium ${
              capabilities.gemini.configured ? "text-emerald-300" : "text-slate-200"
            }`}
          >
            {capabilities.gemini.configured ? "Gemini Live" : "Deterministic Templates"}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {capabilities.gemini.configured
              ? capabilities.gemini.model
              : "Optional: add GEMINI_API_KEY for AI narratives"}
          </p>
        </div>
      </section>

      <section className="flex flex-col gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
          Built-in 1-Click Stack Presets ({PRESET_STACKS.length} loaded)
        </h2>
        <div className="grid gap-4 sm:grid-cols-3">
          {PRESET_STACKS.map((preset) => (
            <article
              key={preset.id}
              className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/50 p-4"
            >
              <div>
                <span className="text-xs font-medium text-rose-300">{preset.badge}</span>
                <h3 className="mt-1 text-base font-semibold text-slate-100">{preset.name}</h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{preset.description}</p>
              </div>
              <p className="mt-4 text-xs text-slate-500">
                {Object.keys(preset.config.mcpServers).length} MCP servers configured
              </p>
            </article>
          ))}
        </div>
      </section>

      <footer className="mt-auto border-t border-slate-800 pt-6 text-xs text-slate-500">
        Engine &amp; architecture initialized (M1). Next milestones: live Wellknown + Sandcovery API
        routes (M2), remote MCP server at <code>/api/mcp</code> (M3), and interactive Attack Graph
        Workbench (M4). See <code>CLAUDE.md</code> &amp; <code>docs/ARCHITECTURE.md</code>.
      </footer>
    </main>
  );
}
