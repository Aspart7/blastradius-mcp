"use client";

import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, type KeyboardEvent } from "react";
import { ROLE_META } from "@/components/ui";
import type { BlastRadiusAnalysis, ClassifiedServer, GraphMode, TaintRole } from "@/components/types";

const COLUMN_ROLES: readonly TaintRole[] = ["untrusted_input", "private_data", "exfiltration_sink"];
const COLUMN_TITLES: Record<TaintRole, string> = {
  untrusted_input: "01 · UNTRUSTED INPUT",
  private_data: "02 · PRIVATE DATA",
  exfiltration_sink: "03 · EXFILTRATION SINK",
};
const ROLE_STROKE: Record<TaintRole, string> = {
  untrusted_input: "#38bdf8",
  private_data: "#f59e0b",
  exfiltration_sink: "#f43f5e",
};

const VB_WIDTH = 960;
const NODE_W = 224;
const NODE_H = 58;
const ROW_STEP = 78;
const HEADER_H = 52;
const COLUMN_X: Record<TaintRole, number> = {
  untrusted_input: 150,
  private_data: 480,
  exfiltration_sink: 810,
};

const LEAK = "#f43f5e";
const GATE = "#f59e0b";
const SAFE = "#10b981";

interface GraphNode {
  key: string;
  role: TaintRole;
  server: ClassifiedServer;
  cx: number;
  cy: number;
  pathCount: number;
}

interface GraphEdge {
  key: string;
  from: GraphNode;
  to: GraphNode;
  pathIds: string[];
  blocked: boolean;
  cutAt: "from" | "to" | null;
}

interface GraphLayout {
  nodes: GraphNode[];
  edges: GraphEdge[];
  height: number;
  inertServers: ClassifiedServer[];
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function buildLayout(analysis: BlastRadiusAnalysis, gatedIds: Set<string>): GraphLayout {
  const byColumn = new Map<TaintRole, ClassifiedServer[]>(
    COLUMN_ROLES.map((role) => [role, analysis.servers.filter((s) => s.roles.includes(role))])
  );
  const maxRows = Math.max(1, ...COLUMN_ROLES.map((role) => byColumn.get(role)?.length ?? 0));
  const height = HEADER_H + maxRows * ROW_STEP + 12;

  const pathCountByNode = new Map<string, number>();
  const bump = (key: string) => pathCountByNode.set(key, (pathCountByNode.get(key) ?? 0) + 1);
  for (const path of analysis.attackPaths) {
    bump(`untrusted_input:${path.sourceServerId}`);
    bump(`private_data:${path.privateServerId}`);
    bump(`exfiltration_sink:${path.sinkServerId}`);
  }

  const nodes: GraphNode[] = [];
  const nodeByKey = new Map<string, GraphNode>();
  for (const role of COLUMN_ROLES) {
    const servers = byColumn.get(role) ?? [];
    const offset = ((maxRows - servers.length) * ROW_STEP) / 2;
    servers.forEach((server, index) => {
      const key = `${role}:${server.id}`;
      const node: GraphNode = {
        key,
        role,
        server,
        cx: COLUMN_X[role],
        cy: HEADER_H + offset + index * ROW_STEP + NODE_H / 2,
        pathCount: pathCountByNode.get(key) ?? 0,
      };
      nodes.push(node);
      nodeByKey.set(key, node);
    });
  }

  const edgeMap = new Map<string, { from: GraphNode; to: GraphNode; pathIds: string[]; blockedAll: boolean }>();
  const addEdge = (fromKey: string, toKey: string, pathId: string, pathBlocked: boolean) => {
    const from = nodeByKey.get(fromKey);
    const to = nodeByKey.get(toKey);
    if (!from || !to) return;
    const key = `${fromKey}->${toKey}`;
    const existing = edgeMap.get(key);
    if (existing) {
      existing.pathIds.push(pathId);
      existing.blockedAll = existing.blockedAll && pathBlocked;
    } else {
      edgeMap.set(key, { from, to, pathIds: [pathId], blockedAll: pathBlocked });
    }
  };

  for (const path of analysis.attackPaths) {
    const blocked = path.involvedServerIds.some((id) => gatedIds.has(id));
    addEdge(`untrusted_input:${path.sourceServerId}`, `private_data:${path.privateServerId}`, path.id, blocked);
    addEdge(`private_data:${path.privateServerId}`, `exfiltration_sink:${path.sinkServerId}`, path.id, blocked);
  }

  const edges: GraphEdge[] = Array.from(edgeMap.entries()).map(([key, edge]) => ({
    key,
    from: edge.from,
    to: edge.to,
    pathIds: edge.pathIds,
    blocked: edge.blockedAll,
    cutAt: gatedIds.has(edge.to.server.id) ? "to" : gatedIds.has(edge.from.server.id) ? "from" : null,
  }));

  return {
    nodes,
    edges,
    height,
    inertServers: analysis.servers.filter((s) => s.roles.length === 0),
  };
}

function edgePath(edge: GraphEdge): string {
  const x1 = edge.from.cx + NODE_W / 2;
  const y1 = edge.from.cy;
  const x2 = edge.to.cx - NODE_W / 2;
  const y2 = edge.to.cy;
  const mx = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
}

const PLATE_W = 50;
const PLATE_OFFSET = 29;

interface CutPlate {
  key: string;
  x: number;
  y: number;
}

/**
 * One "BLOCKED" plate per gated node side: many edges converge on the same node port, so a
 * per-edge label would stack illegibly.
 */
function buildCutPlates(edges: GraphEdge[]): CutPlate[] {
  const plates = new Map<string, CutPlate>();
  for (const edge of edges) {
    if (!edge.blocked || edge.cutAt === null) continue;
    if (edge.cutAt === "to") {
      const key = `${edge.to.key}:in`;
      plates.set(key, { key, x: edge.to.cx - NODE_W / 2 - PLATE_OFFSET, y: edge.to.cy });
    } else {
      const key = `${edge.from.key}:out`;
      plates.set(key, { key, x: edge.from.cx + NODE_W / 2 + PLATE_OFFSET, y: edge.from.cy });
    }
  }
  return Array.from(plates.values());
}

function onActivate(event: KeyboardEvent<SVGGElement>, action: () => void) {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    action();
  }
}

export interface AttackGraphProps {
  analysis: BlastRadiusAnalysis;
  mode: GraphMode;
  onModeChange: (mode: GraphMode) => void;
  selectedServerId: string | null;
  onSelectServer: (serverId: string | null) => void;
  busy?: boolean;
}

export function AttackGraph({
  analysis,
  mode,
  onModeChange,
  selectedServerId,
  onSelectServer,
  busy = false,
}: AttackGraphProps) {
  const gatedIds = useMemo(
    () => new Set(analysis.minCut.checkpoints.map((cp) => cp.serverId)),
    [analysis.minCut.checkpoints]
  );
  const layout = useMemo(() => buildLayout(analysis, gatedIds), [analysis, gatedIds]);
  const cutPlates = useMemo(() => buildCutPlates(layout.edges), [layout.edges]);

  const isAfter = mode === "after";
  const activeChains = isAfter
    ? Math.max(0, analysis.minCut.totalPaths - analysis.minCut.pathsBlocked)
    : analysis.totalAttackPaths;
  const hasPaths = analysis.totalAttackPaths > 0;

  const selectedKeys = useMemo(() => {
    if (!selectedServerId) return null;
    return new Set(layout.nodes.filter((n) => n.server.id === selectedServerId).map((n) => n.key));
  }, [layout.nodes, selectedServerId]);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-stretch justify-between gap-3">
        <div role="tablist" aria-label="Policy view" className="grid flex-1 grid-cols-2 gap-1 rounded-lg border border-line bg-canvas p-1 sm:max-w-xl">
          <button
            type="button"
            role="tab"
            aria-selected={!isAfter}
            onClick={() => onModeChange("before")}
            className={`flex items-center justify-center gap-2 rounded-md px-3 py-2 text-left text-[12.5px] font-semibold transition ${
              !isAfter ? "bg-leak/15 text-rose-200 ring-1 ring-leak/50" : "text-ink-muted hover:text-ink"
            }`}
          >
            <ShieldAlert className="size-4 shrink-0" />
            <span>
              Before Policy <span className="font-normal opacity-70">(Unprotected)</span>
            </span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={isAfter}
            onClick={() => onModeChange("after")}
            className={`flex items-center justify-center gap-2 rounded-md px-3 py-2 text-left text-[12.5px] font-semibold transition ${
              isAfter ? "bg-safe/15 text-emerald-200 ring-1 ring-safe/50" : "text-ink-muted hover:text-ink"
            }`}
          >
            <ShieldCheck className="size-4 shrink-0" />
            <span>
              After Min-Cut Policy <span className="font-normal opacity-70">(Hardened)</span>
            </span>
          </button>
        </div>

        <div
          className={`flex min-w-[150px] items-center justify-between gap-3 rounded-lg border px-3 py-1.5 ${
            activeChains > 0 ? "border-leak/40 bg-leak/10" : "border-safe/40 bg-safe/10"
          }`}
        >
          <span className="eyebrow !text-ink-muted">Active chains</span>
          <span
            aria-live="polite"
            className={`font-mono text-2xl font-semibold tabular-nums ${
              activeChains > 0 ? "text-rose-300" : "text-emerald-300"
            }`}
          >
            {activeChains}
          </span>
        </div>
      </div>

      <div className={`relative overflow-hidden rounded-lg border border-line bg-canvas/80 transition-opacity ${busy ? "opacity-50" : ""}`}>
        {layout.nodes.length === 0 ? (
          <div className="flex h-56 items-center justify-center px-6 text-center font-mono text-xs text-ink-muted">
            No server in this stack carries a taint role — there is nothing to chain.
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${VB_WIDTH} ${layout.height}`}
            className="block h-auto w-full"
            role="img"
            aria-label={`Compositional attack graph: ${analysis.totalAttackPaths} Lethal Trifecta paths, ${
              isAfter ? "after" : "before"
            } Min-Cut policy`}
          >
            <defs>
              <filter id="leak-glow" x="-20%" y="-50%" width="140%" height="200%">
                <feGaussianBlur stdDeviation="3.2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <marker id="arrow-leak" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill={LEAK} />
              </marker>
              <marker id="arrow-safe" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill={SAFE} />
              </marker>
            </defs>

            {COLUMN_ROLES.map((role) => (
              <g key={role}>
                <text
                  x={COLUMN_X[role]}
                  y={22}
                  textAnchor="middle"
                  fill={ROLE_STROKE[role]}
                  fontFamily="var(--font-mono)"
                  fontSize="11"
                  letterSpacing="1.6"
                  fontWeight="600"
                >
                  {COLUMN_TITLES[role]}
                </text>
                <line
                  x1={COLUMN_X[role] - NODE_W / 2}
                  x2={COLUMN_X[role] + NODE_W / 2}
                  y1={32}
                  y2={32}
                  stroke={ROLE_STROKE[role]}
                  strokeOpacity="0.35"
                />
              </g>
            ))}

            {layout.edges.map((edge) => {
              const blockedView = isAfter && edge.blocked;
              const dimmed =
                selectedKeys !== null && !selectedKeys.has(edge.from.key) && !selectedKeys.has(edge.to.key);
              const color = blockedView ? SAFE : LEAK;
              const width = 1.4 + Math.min(3, edge.pathIds.length * 0.45);
              return (
                <g key={edge.key} opacity={dimmed ? 0.14 : 1}>
                  <path
                    d={edgePath(edge)}
                    fill="none"
                    stroke={color}
                    strokeWidth={width}
                    strokeOpacity={blockedView ? 0.75 : 0.9}
                    strokeDasharray={blockedView ? "3 6" : undefined}
                    className={blockedView ? undefined : "edge-active"}
                    filter={blockedView ? undefined : "url(#leak-glow)"}
                    markerEnd={blockedView ? "url(#arrow-safe)" : "url(#arrow-leak)"}
                  >
                    <title>
                      {`${edge.from.server.name} → ${edge.to.server.name} · ${edge.pathIds.length} path(s) · ${
                        blockedView ? "BLOCKED" : "ACTIVE"
                      }`}
                    </title>
                  </path>
                </g>
              );
            })}

            {isAfter &&
              cutPlates.map((plate) => (
                <g key={plate.key} transform={`translate(${plate.x} ${plate.y})`} pointerEvents="none">
                  <rect x={-PLATE_W / 2} y={-8.5} width={PLATE_W} height={17} rx={3.5} fill="#06090f" stroke={SAFE} strokeOpacity="0.85" />
                  <text textAnchor="middle" y={3.5} fill={SAFE} fontFamily="var(--font-mono)" fontSize="8.5" fontWeight="700" letterSpacing="0.6">
                    BLOCKED
                  </text>
                </g>
              ))}

            {layout.nodes.map((node) => {
              const gated = gatedIds.has(node.server.id);
              const showGate = isAfter && gated;
              const selected = selectedServerId === node.server.id;
              const dimmed = selectedServerId !== null && !selected;
              const chained = node.pathCount > 0;
              const stroke = showGate
                ? GATE
                : selected
                  ? "#e6ebf5"
                  : !isAfter && chained
                    ? "#7f2a3a"
                    : isAfter && chained
                      ? "#1e5a48"
                      : "#2a3446";
              const wk = node.server.wellknown;
              const x = node.cx - NODE_W / 2;
              const y = node.cy - NODE_H / 2;
              const toggle = () => onSelectServer(selected ? null : node.server.id);

              return (
                <g
                  key={node.key}
                  role="button"
                  tabIndex={0}
                  aria-pressed={selected}
                  aria-label={`${node.server.name}, ${ROLE_META[node.role].label}${showGate ? ", human approval gate" : ""}`}
                  onClick={toggle}
                  onKeyDown={(e) => onActivate(e, toggle)}
                  opacity={dimmed ? 0.45 : 1}
                  className="cursor-pointer outline-none [&:focus-visible>rect:first-of-type]:stroke-sky-300"
                >
                  <title>{`${node.server.name} — click to inspect evidence`}</title>
                  <rect
                    x={x}
                    y={y}
                    width={NODE_W}
                    height={NODE_H}
                    rx={7}
                    fill={showGate ? "#1a1508" : "#0f1521"}
                    stroke={stroke}
                    strokeWidth={selected || showGate ? 1.8 : 1.1}
                  />
                  <rect x={x} y={y + 8} width={3} height={NODE_H - 16} rx={1.5} fill={ROLE_STROKE[node.role]} />
                  <text x={x + 14} y={y + 24} fill="#e6ebf5" fontSize="13.5" fontWeight="600">
                    {truncate(node.server.name, 21)}
                  </text>
                  <text x={x + 14} y={y + 43} fill="#8a96ab" fontFamily="var(--font-mono)" fontSize="10.5">
                    {`${node.server.transport.toUpperCase()} · ${node.pathCount} path${node.pathCount === 1 ? "" : "s"}${
                      node.server.readOnlyHint ? " · RO" : ""
                    }`}
                  </text>

                  {wk && (
                    <g transform={`translate(${x + NODE_W - 46} ${y + 10})`}>
                      <rect
                        width={36}
                        height={16}
                        rx={3}
                        fill={wk.claimVerified ? "#062a20" : "#111827"}
                        stroke={wk.claimVerified ? SAFE : "#566176"}
                        strokeOpacity="0.8"
                      />
                      <text x={18} y={11.5} textAnchor="middle" fill={wk.claimVerified ? SAFE : "#8a96ab"} fontFamily="var(--font-mono)" fontSize="9" fontWeight="700">
                        {wk.claimVerified ? "WK ✓" : "WK"}
                      </text>
                      <title>{`Wellknown: ${wk.handle} · ${wk.status} · ${wk.claimVerified ? "verified" : "unverified"}`}</title>
                    </g>
                  )}

                  {showGate && (
                    <g transform={`translate(${x + NODE_W - 22} ${y + NODE_H - 24})`} className="gate-pulse">
                      <path d="M9 0 L18 3.5 V9 C18 14.5 14 18.5 9 20 C4 18.5 0 14.5 0 9 V3.5 Z" fill={GATE} fillOpacity="0.18" stroke={GATE} strokeWidth="1.4" />
                      <path d="M5.5 10 L8 12.5 L12.5 7.5" fill="none" stroke={GATE} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                    </g>
                  )}
                  {showGate && (
                    <g transform={`translate(${x + 10} ${y - 9})`}>
                      <rect width={92} height={16} rx={3} fill="#06090f" stroke={GATE} strokeOpacity="0.8" />
                      <text x={46} y={11.5} textAnchor="middle" fill={GATE} fontFamily="var(--font-mono)" fontSize="9" fontWeight="700" letterSpacing="0.8">
                        HUMAN GATE
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {!hasPaths && (
              <g>
                <rect x={VB_WIDTH / 2 - 210} y={layout.height / 2 - 18} width={420} height={36} rx={6} fill="#06090f" stroke={SAFE} strokeOpacity="0.6" />
                <text x={VB_WIDTH / 2} y={layout.height / 2 + 5} textAnchor="middle" fill={SAFE} fontFamily="var(--font-mono)" fontSize="12" fontWeight="600">
                  NO COMPLETE TRIFECTA · 0 EXFILTRATION CHAINS
                </text>
              </g>
            )}
          </svg>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 font-mono text-[10.5px] text-ink-muted">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="flex items-center gap-1.5">
            <span className="h-0.5 w-5 bg-leak" /> active chain
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-0 w-5 border-t-2 border-dashed border-safe" /> severed by gate
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm border border-gate bg-gate/20" /> human approval gate
          </span>
          <span className="flex items-center gap-1.5">
            <span className="rounded-sm border border-safe px-1 text-[9px] text-emerald-400">WK ✓</span> Wellknown verified
          </span>
        </div>
        <span>
          {analysis.attackPathsTruncated
            ? `Drawing top ${analysis.attackPaths.length} of ${analysis.totalAttackPaths} paths`
            : "Click a node to inspect evidence"}
        </span>
      </div>

      {layout.inertServers.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="eyebrow mr-1">No taint role</span>
          {layout.inertServers.map((server) => (
            <button
              key={server.id}
              type="button"
              onClick={() => onSelectServer(selectedServerId === server.id ? null : server.id)}
              className={`rounded border px-2 py-0.5 font-mono text-[11px] transition ${
                selectedServerId === server.id
                  ? "border-ink text-ink"
                  : "border-line-strong text-ink-muted hover:text-ink"
              }`}
            >
              {server.name}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
