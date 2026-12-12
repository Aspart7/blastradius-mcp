"use client";

import { X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CopyButton } from "@/components/ui";

type ClientId = "claude-code" | "claude-desktop" | "cursor";

const CLIENTS: Array<{ id: ClientId; label: string; file: string }> = [
  { id: "claude-code", label: "Claude Code", file: ".mcp.json (project) — or run the CLI command" },
  { id: "claude-desktop", label: "Claude Desktop", file: "claude_desktop_config.json (bridged via mcp-remote)" },
  { id: "cursor", label: "Cursor", file: "~/.cursor/mcp.json or .cursor/mcp.json" },
];

function snippetFor(client: ClientId, endpoint: string): { json: string; command?: string } {
  if (client === "claude-code") {
    return {
      command: `claude mcp add --transport http blastradius ${endpoint}`,
      json: JSON.stringify({ mcpServers: { blastradius: { type: "http", url: endpoint } } }, null, 2),
    };
  }
  if (client === "claude-desktop") {
    return {
      json: JSON.stringify(
        { mcpServers: { blastradius: { command: "npx", args: ["-y", "mcp-remote", endpoint] } } },
        null,
        2
      ),
    };
  }
  return { json: JSON.stringify({ mcpServers: { blastradius: { url: endpoint } } }, null, 2) };
}

interface DiscoveryDoc {
  tools?: unknown;
}

type LiveTest =
  | { state: "idle" }
  | { state: "running" }
  | { state: "ok"; latencyMs: number; tools: string[]; httpStatus: number }
  | { state: "error"; message: string };

/** Sends a real JSON-RPC `tools/list` to the hosted MCP endpoint from the browser and times it. */
async function runToolsListProbe(): Promise<LiveTest> {
  const started = performance.now();
  try {
    const res = await fetch("/api/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method: "tools/list", params: {} }),
    });
    const latencyMs = Math.round(performance.now() - started);
    const body = (await res.json().catch(() => null)) as
      | { result?: { tools?: Array<{ name?: unknown }> }; error?: { message?: unknown } }
      | null;
    if (!res.ok || !body?.result?.tools) {
      const msg = typeof body?.error?.message === "string" ? body.error.message : `HTTP ${res.status}`;
      return { state: "error", message: `tools/list failed: ${msg}` };
    }
    const tools = body.result.tools
      .map((t) => (typeof t.name === "string" ? t.name : ""))
      .filter((name) => name.length > 0);
    return { state: "ok", latencyMs, tools, httpStatus: res.status };
  } catch (error) {
    return { state: "error", message: error instanceof Error ? error.message : "Network error" };
  }
}

export function ConnectMcpModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [client, setClient] = useState<ClientId>("claude-code");
  const [endpoint, setEndpoint] = useState("/api/mcp");
  const [tools, setTools] = useState<string[]>([]);
  const [liveTest, setLiveTest] = useState<LiveTest>({ state: "idle" });
  const dialogRef = useRef<HTMLDivElement>(null);

  const handleLiveTest = async () => {
    setLiveTest({ state: "running" });
    setLiveTest(await runToolsListProbe());
  };

  useEffect(() => {
    if (!open) return;
    setEndpoint(`${window.location.origin}/api/mcp`);
    const controller = new AbortController();
    fetch("/api/mcp", { headers: { Accept: "application/json" }, signal: controller.signal })
      .then((res) => (res.ok ? (res.json() as Promise<DiscoveryDoc>) : null))
      .then((doc) => {
        if (doc && Array.isArray(doc.tools)) {
          setTools(doc.tools.filter((t): t is string => typeof t === "string"));
        }
      })
      .catch(() => undefined);

    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    dialogRef.current?.focus();
    return () => {
      controller.abort();
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  if (!open) return null;
  const snippet = snippetFor(client, endpoint);
  const meta = CLIENTS.find((c) => c.id === client);

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/70 p-4 pt-[8vh] backdrop-blur-sm"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="connect-mcp-title"
        tabIndex={-1}
        className="panel w-full max-w-2xl p-5 outline-none"
      >
        <div className="flex items-start justify-between gap-4">
          <div>
            <p className="eyebrow">Hosted remote MCP · Streamable HTTP · stateless</p>
            <h2 id="connect-mcp-title" className="mt-1 text-lg font-semibold text-ink">
              Connect BlastRadius to your agent
            </h2>
            <p className="mt-1 font-mono text-[12px] text-emerald-300">{endpoint}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded p-1 text-ink-muted transition hover:bg-line hover:text-ink"
          >
            <X className="size-5" />
          </button>
        </div>

        <div role="tablist" aria-label="MCP client" className="mt-4 flex flex-wrap gap-1 rounded-md border border-line bg-canvas p-1">
          {CLIENTS.map((c) => (
            <button
              key={c.id}
              type="button"
              role="tab"
              aria-selected={client === c.id}
              onClick={() => setClient(c.id)}
              className={`rounded px-3 py-1 text-[12.5px] font-medium transition ${
                client === c.id ? "bg-panel-raised text-ink ring-1 ring-line-strong" : "text-ink-muted hover:text-ink"
              }`}
            >
              {c.label}
            </button>
          ))}
        </div>

        <p className="mt-3 font-mono text-[11px] text-ink-faint">{meta?.file}</p>

        {snippet.command && (
          <div className="mt-2 flex items-center justify-between gap-2 rounded-md border border-line bg-[#04060a] px-3 py-2">
            <code className="min-w-0 truncate font-mono text-[12px] text-ink">{snippet.command}</code>
            <CopyButton text={snippet.command} />
          </div>
        )}

        <div className="relative mt-2">
          <pre className="scroll-thin max-h-64 overflow-auto rounded-md border border-line bg-[#04060a] p-3 pr-24 font-mono text-[12px] leading-relaxed text-ink">
            {snippet.json}
          </pre>
          <div className="absolute top-2 right-2">
            <CopyButton text={snippet.json} />
          </div>
        </div>

        <div className="mt-4">
          <p className="eyebrow">Exposed tools</p>
          <ul className="mt-1.5 flex flex-wrap gap-1.5">
            {(tools.length > 0
              ? tools
              : ["analyze_mcp_stack", "compute_min_cut_policy", "simulate_blast_radius", "find_safer_mcp_alternatives"]
            ).map((tool) => (
              <li key={tool} className="rounded border border-line-strong bg-canvas px-2 py-0.5 font-mono text-[11.5px] text-ink">
                {tool}
              </li>
            ))}
          </ul>
        </div>

        <div className="mt-4 rounded-md border border-line bg-canvas/70 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="eyebrow">Live endpoint check</p>
            <button
              type="button"
              onClick={() => void handleLiveTest()}
              disabled={liveTest.state === "running"}
              className="inline-flex items-center gap-1.5 rounded-md border border-safe/50 bg-safe/10 px-2.5 py-1 font-mono text-[11.5px] font-semibold text-emerald-200 transition hover:bg-safe/20 disabled:opacity-50"
            >
              {liveTest.state === "running" ? "Calling…" : "Test Live /api/mcp (tools/list)"}
            </button>
          </div>
          {liveTest.state === "ok" && (
            <div role="status" className="mt-2 font-mono text-[11.5px]">
              <p className="text-emerald-300">
                ✓ JSON-RPC tools/list · HTTP {liveTest.httpStatus} · {liveTest.latencyMs} ms · {liveTest.tools.length} tools
              </p>
              <ul className="mt-1.5 flex flex-wrap gap-1.5">
                {liveTest.tools.map((tool) => (
                  <li key={tool} className="rounded border border-safe/40 bg-safe/10 px-2 py-0.5 text-emerald-200">
                    {tool}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {liveTest.state === "error" && (
            <p role="alert" className="mt-2 font-mono text-[11.5px] text-rose-300">
              ✗ {liveTest.message}
            </p>
          )}
          {liveTest.state === "idle" && (
            <p className="mt-1.5 font-mono text-[10.5px] text-ink-faint">
              Sends a real stateless JSON-RPC request from your browser to this deployment.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
