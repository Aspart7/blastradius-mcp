"use client";

import { BadgeCheck, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useState, type KeyboardEvent } from "react";
import { ROLE_META } from "@/components/ui";
import type { BlastRadiusAnalysis, ClassifiedServer, GraphMode, TaintRole } from "@/components/types";
import { enforcedGateForPath } from "@/lib/engine/claudeCode";

/* ---- Geometry: three 224px columns with 106px beam corridors (matches the cover strands) ---- */

const COLUMN_ROLES: readonly TaintRole[] = ["untrusted_input", "private_data", "exfiltration_sink"];
const COLUMN_TITLES: Record<TaintRole, string> = {
  untrusted_input: "Untrusted Input",
  private_data: "Private Data",
  exfiltration_sink: "Exfiltration Sink",
};

const CYAN = "#38bdf8";
const AMBER = "#f59e0b";
const CRIMSON = "#f43f5e";
const EMERALD = "#10b981";
const ROLE_COLOR: Record<TaintRole, string> = {
  untrusted_input: CYAN,
  private_data: AMBER,
  exfiltration_sink: CRIMSON,
};

const VB_WIDTH = 960;
const NODE_W = 224;
const NODE_H = 60;
const ROW_STEP = 80;
const HEADER_H = 58;
const SHIELD_GAP = 22;
const COLUMN_X: Record<TaintRole, number> = {
  untrusted_input: 150,
  private_data: 480,
  exfiltration_sink: 810,
};

/* ---- Model ---------------------------------------------------------------------------------- */

interface GraphNode {
  key: string;
  role: TaintRole;
  server: ClassifiedServer;
  cx: number;
  cy: number;
  pathCount: number;
}

/** How one beam looks after the Min-Cut policy, from the enforced gate of each path through it. */
type BeamState = "leak" | "stopped" | "approach" | "dead";
const STATE_RANK: Record<BeamState, number> = { leak: 3, stopped: 2, approach: 1, dead: 0 };

interface GraphEdge {
  key: string;
  from: GraphNode;
  to: GraphNode;
  pathIds: string[];
  after: BeamState;
  corridor: "a" | "b";
}

interface GraphModel {
  nodes: GraphNode[];
  edges: GraphEdge[];
  height: number;
  inertServers: ClassifiedServer[];
  gateNodeKeys: Set<string>;
  protectedSinkKeys: Set<string>;
  pathsByNode: Map<string, string[]>;
  keysByPath: Map<string, { nodes: string[]; edges: string[]; chain: string }>;
  activeAfter: number;
}

function buildModel(analysis: BlastRadiusAnalysis): GraphModel {
  const byColumn = new Map<TaintRole, ClassifiedServer[]>(
    COLUMN_ROLES.map((role) => [role, analysis.servers.filter((s) => s.roles.includes(role))])
  );
  const maxRows = Math.max(1, ...COLUMN_ROLES.map((role) => byColumn.get(role)?.length ?? 0));
  const height = HEADER_H + maxRows * ROW_STEP + 8;
  const nameById = new Map(analysis.servers.map((s) => [s.id, s.name]));

  const pathsByNode = new Map<string, string[]>();
  const pathsByEdge = new Map<string, string[]>();
  const keysByPath = new Map<string, { nodes: string[]; edges: string[]; chain: string }>();
  const push = (map: Map<string, string[]>, key: string, id: string) => {
    const list = map.get(key);
    if (list) list.push(id);
    else map.set(key, [id]);
  };

  const gateNodeKeys = new Set<string>();
  const edgeAfter = new Map<string, BeamState>();
  const sinkBlocked = new Map<string, boolean>();
  const raise = (key: string, state: BeamState) => {
    const current = edgeAfter.get(key);
    if (current === undefined || STATE_RANK[state] > STATE_RANK[current]) edgeAfter.set(key, state);
  };
  let activeAfter = 0;

  for (const path of analysis.attackPaths) {
    const seq = [
      `untrusted_input:${path.sourceServerId}`,
      `private_data:${path.privateServerId}`,
      `exfiltration_sink:${path.sinkServerId}`,
    ] as const;
    const e1 = `${seq[0]}->${seq[1]}`;
    const e2 = `${seq[1]}->${seq[2]}`;
    seq.forEach((key) => push(pathsByNode, key, path.id));
    push(pathsByEdge, e1, path.id);
    push(pathsByEdge, e2, path.id);
    keysByPath.set(path.id, {
      nodes: [...seq],
      edges: [e1, e2],
      chain:
        path.kind === "single_server_trifecta"
          ? `${nameById.get(path.sourceServerId) ?? path.sourceServerId} alone (single-server trifecta)`
          : [path.sourceServerId, path.privateServerId, path.sinkServerId]
              .map((id) => nameById.get(id) ?? id)
              .join(" → "),
    });

    // The shield goes exactly where the exported policy enforces the cut for this path.
    const gate = enforcedGateForPath(analysis, path);
    const gateKey = gate ? `${gate.role}:${gate.serverId}` : null;
    const gateIndex = gateKey ? seq.indexOf(gateKey as (typeof seq)[number]) : -1;
    if (gateKey && gateIndex >= 0) {
      gateNodeKeys.add(gateKey);
      raise(e1, gateIndex === 0 ? "dead" : gateIndex === 1 ? "stopped" : "approach");
      raise(e2, gateIndex === 2 ? "stopped" : "dead");
    } else {
      activeAfter += 1;
      raise(e1, "leak");
      raise(e2, "leak");
    }
    sinkBlocked.set(seq[2], (sinkBlocked.get(seq[2]) ?? true) && gateIndex >= 0);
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
        pathCount: pathsByNode.get(key)?.length ?? 0,
      };
      nodes.push(node);
      nodeByKey.set(key, node);
    });
  }

  const edges: GraphEdge[] = [];
  for (const [key, pathIds] of pathsByEdge) {
    const [fromKey, toKey] = key.split("->") as [string, string];
    const from = nodeByKey.get(fromKey);
    const to = nodeByKey.get(toKey);
    if (!from || !to) continue;
    edges.push({
      key,
      from,
      to,
      pathIds,
      after: edgeAfter.get(key) ?? "leak",
      corridor: from.role === "untrusted_input" ? "a" : "b",
    });
  }

  const protectedSinkKeys = new Set(
    [...sinkBlocked.entries()].filter(([, blocked]) => blocked).map(([key]) => key)
  );

  return {
    nodes,
    edges,
    height,
    inertServers: analysis.servers.filter((s) => s.roles.length === 0),
    gateNodeKeys,
    protectedSinkKeys,
    pathsByNode,
    keysByPath,
    activeAfter,
  };
}

/* ---- Beam paths ----------------------------------------------------------------------------- */

function beamEnds(edge: GraphEdge) {
  const x1 = edge.from.cx + NODE_W / 2;
  const xIn = edge.to.cx - NODE_W / 2;
  const xShield = xIn - SHIELD_GAP;
  return { x1, y1: edge.from.cy, xIn, xShield, y2: edge.to.cy };
}

function curveTo(edge: GraphEdge): string {
  const { x1, y1, xShield, y2 } = beamEnds(edge);
  const mx = (x1 + xShield) / 2;
  return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${xShield} ${y2}`;
}

function fullBeam(edge: GraphEdge): string {
  const { xIn, y2 } = beamEnds(edge);
  return `${curveTo(edge)} L ${xIn} ${y2}`;
}

/** Approximate advance widths (em) for IBM Plex Sans semibold, so long names never cross the badge. */
function charEm(ch: string): number {
  if (/[ijlI.,:;|!'`]/.test(ch)) return 0.3;
  if (/[ftr()\[\]\-/ ]/.test(ch)) return 0.4;
  if (/[mwMW@]/.test(ch)) return 0.88;
  if (/[A-Z0-9]/.test(ch)) return 0.64;
  return 0.56;
}

function fitName(text: string, maxPx: number, fontSize: number): string {
  const width = (s: string) => [...s].reduce((sum, ch) => sum + charEm(ch) * fontSize, 0);
  if (width(text) <= maxPx) return text;
  const ellipsis = 0.9 * fontSize;
  let out = "";
  for (const ch of text) {
    if (width(out + ch) + ellipsis > maxPx) break;
    out += ch;
  }
  return `${out}…`;
}

function onActivate(event: KeyboardEvent<SVGGElement>, action: () => void) {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    action();
  }
}

/* ---- Component ------------------------------------------------------------------------------ */

export interface AttackGraphProps {
  analysis: BlastRadiusAnalysis;
  mode: GraphMode;
  onModeChange: (mode: GraphMode) => void;
  selectedServerId: string | null;
  onSelectServer: (serverId: string | null) => void;
  busy?: boolean;
}

type Focus = { kind: "node"; key: string } | { kind: "edge"; key: string } | null;

export function AttackGraph({
  analysis,
  mode,
  onModeChange,
  selectedServerId,
  onSelectServer,
  busy = false,
}: AttackGraphProps) {
  const model = useMemo(() => buildModel(analysis), [analysis]);
  const [hover, setHover] = useState<Focus>(null);
  const [certOn, setCertOn] = useState(false);
  const certificate = analysis.minCut.certificate;
  const witnessIds = useMemo(
    () => (certificate?.witnessPaths ?? []).map((w) => w.pathId).filter((id) => model.keysByPath.has(id)),
    [certificate, model]
  );
  const showCert = certOn && witnessIds.length > 0;

  const isAfter = mode === "after";
  const activeChains = isAfter
    ? Math.max(0, analysis.minCut.totalPaths - analysis.minCut.pathsBlocked)
    : analysis.totalAttackPaths;
  const hasPaths = analysis.totalAttackPaths > 0;

  // Hover/focus (or the selected server) isolates every full Source → Private → Sink chain through it.
  const lit = useMemo(() => {
    let pathIds: string[] = [];
    if (hover?.kind === "node") pathIds = model.pathsByNode.get(hover.key) ?? [];
    else if (hover?.kind === "edge") pathIds = model.edges.find((e) => e.key === hover.key)?.pathIds ?? [];
    else if (showCert) pathIds = witnessIds;
    else if (selectedServerId) {
      pathIds = model.nodes
        .filter((n) => n.server.id === selectedServerId)
        .flatMap((n) => model.pathsByNode.get(n.key) ?? []);
    } else {
      return null;
    }
    const nodes = new Set<string>();
    const edges = new Set<string>();
    if (hover?.kind === "node") nodes.add(hover.key);
    if (!hover && !showCert && selectedServerId) {
      for (const n of model.nodes) if (n.server.id === selectedServerId) nodes.add(n.key);
    }
    for (const id of pathIds) {
      const keys = model.keysByPath.get(id);
      if (!keys) continue;
      keys.nodes.forEach((k) => nodes.add(k));
      keys.edges.forEach((k) => edges.add(k));
    }
    return { nodes, edges, pathIds: [...new Set(pathIds)] };
  }, [hover, selectedServerId, model, showCert, witnessIds]);

  const focusLine = useMemo(() => {
    if (!lit || (showCert && !hover)) return null;
    let subject = "";
    if (hover?.kind === "node") subject = model.nodes.find((n) => n.key === hover.key)?.server.name ?? "";
    else if (hover?.kind === "edge") {
      const edge = model.edges.find((e) => e.key === hover.key);
      subject = edge ? `${edge.from.server.name} → ${edge.to.server.name}` : "";
    } else subject = analysis.servers.find((s) => s.id === selectedServerId)?.name ?? "";
    const example = lit.pathIds[0] ? model.keysByPath.get(lit.pathIds[0])?.chain : undefined;
    return { subject, count: lit.pathIds.length, example };
  }, [lit, hover, model, analysis.servers, selectedServerId, showCert]);

  const dim = (on: boolean) => (lit && !on ? 0.15 : 1);
  const midY = model.height / 2 + 10;

  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-stretch justify-between gap-2">
        <div
          role="tablist"
          aria-label="Policy view"
          className="grid min-w-0 flex-1 basis-full grid-cols-2 gap-1 rounded-[10px] border border-line bg-rail p-1 sm:max-w-[600px] sm:basis-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={!isAfter}
            onClick={() => onModeChange("before")}
            className={`flex min-w-0 items-center justify-center gap-2 rounded-[7px] px-2.5 py-1.5 text-[13px] font-semibold transition-colors ${
              !isAfter
                ? "bg-leak/15 text-rose-100 shadow-[inset_0_0_0_1px_rgba(244,63,94,0.5),inset_0_1px_0_rgba(255,255,255,0.06)]"
                : "text-ink-muted hover:bg-white/[0.03] hover:text-ink"
            }`}
          >
            <ShieldAlert aria-hidden="true" className="size-4 shrink-0 max-sm:hidden" />
            <span className="truncate">
              Before Policy <span className="hidden font-normal opacity-70 sm:inline">(Unprotected)</span>
            </span>
            <kbd className="hidden h-[18px] min-w-[18px] items-center justify-center rounded border border-white/15 bg-black/30 px-1 font-mono text-[10px] text-ink-muted md:inline-flex">
              B
            </kbd>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={isAfter}
            onClick={() => onModeChange("after")}
            className={`flex min-w-0 items-center justify-center gap-2 rounded-[7px] px-2.5 py-1.5 text-[13px] font-semibold transition-colors ${
              isAfter
                ? "bg-safe/15 text-emerald-100 shadow-[inset_0_0_0_1px_rgba(16,185,129,0.5),inset_0_1px_0_rgba(255,255,255,0.06)]"
                : "text-ink-muted hover:bg-white/[0.03] hover:text-ink"
            }`}
          >
            <ShieldCheck aria-hidden="true" className="size-4 shrink-0 max-sm:hidden" />
            <span className="truncate">
              After Min-Cut Policy <span className="hidden font-normal opacity-70 sm:inline">(Hardened)</span>
            </span>
            <kbd className="hidden h-[18px] min-w-[18px] items-center justify-center rounded border border-white/15 bg-black/30 px-1 font-mono text-[10px] text-ink-muted md:inline-flex">
              A
            </kbd>
          </button>
        </div>

        <div
          className={`flex items-center justify-between gap-3 rounded-[10px] border px-3 py-1.5 transition-colors max-sm:w-full sm:py-0 ${
            activeChains > 0 ? "border-leak/40 bg-leak/[0.08]" : "border-safe/40 bg-safe/[0.08]"
          }`}
        >
          <span className="text-[12.5px] font-medium text-ink-muted">Active chains</span>
          <span
            aria-live="polite"
            className={`font-[family-name:var(--font-display)] text-[26px] leading-none font-semibold tabular-nums ${
              activeChains > 0 ? "text-rose-300" : "text-emerald-300"
            }`}
          >
            {activeChains}
          </span>
        </div>
      </div>

      <div
        translate="no"
        className={`scroll-thin relative overflow-x-auto overflow-y-hidden overscroll-x-contain rounded-[10px] border border-line bg-[#05080f] transition-opacity ${busy ? "opacity-50" : ""}`}
      >
        {model.nodes.length === 0 ? (
          <div className="flex h-56 items-center justify-center px-6 text-center text-[13px] text-ink-muted">
            No server in this stack carries a taint role, so there is nothing to chain.
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${VB_WIDTH} ${model.height}`}
            className="block h-auto w-full min-w-[680px] select-none"
            role="img"
            aria-label={`Compositional attack graph: ${analysis.totalAttackPaths} Lethal Trifecta paths, ${
              isAfter
                ? `after the Min-Cut policy, ${model.gateNodeKeys.size} human gate${model.gateNodeKeys.size === 1 ? "" : "s"}`
                : "before any policy"
            }`}
            onMouseLeave={() => setHover(null)}
          >
            <defs>
              <pattern id="g-dots" width="18" height="18" patternUnits="userSpaceOnUse">
                <circle cx="9" cy="9" r="0.85" fill="rgba(148,163,184,0.12)" />
              </pattern>
              {(
                [
                  ["aura-cyan", CYAN],
                  ["aura-amber", AMBER],
                  ["aura-crimson", CRIMSON],
                  ["aura-emerald", EMERALD],
                ] as const
              ).map(([id, color]) => (
                <radialGradient key={id} id={id}>
                  <stop offset="0%" stopColor={color} stopOpacity="0.16" />
                  <stop offset="60%" stopColor={color} stopOpacity="0.04" />
                  <stop offset="100%" stopColor={color} stopOpacity="0" />
                </radialGradient>
              ))}
              <linearGradient id="beam-a" gradientUnits="userSpaceOnUse" x1={COLUMN_X.untrusted_input + NODE_W / 2} x2={COLUMN_X.private_data - NODE_W / 2 - SHIELD_GAP} y1="0" y2="0">
                <stop offset="0%" stopColor={CYAN} />
                <stop offset="100%" stopColor={AMBER} />
              </linearGradient>
              <linearGradient id="beam-b" gradientUnits="userSpaceOnUse" x1={COLUMN_X.private_data + NODE_W / 2} x2={COLUMN_X.exfiltration_sink - NODE_W / 2 - SHIELD_GAP} y1="0" y2="0">
                <stop offset="0%" stopColor={AMBER} />
                <stop offset="100%" stopColor={CRIMSON} />
              </linearGradient>
              <linearGradient id="node-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#172033" />
                <stop offset="100%" stopColor="#0c111c" />
              </linearGradient>
              <linearGradient id="node-fill-gate" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#122a24" />
                <stop offset="100%" stopColor="#0a1512" />
              </linearGradient>
              <linearGradient id="shield-core" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={AMBER} stopOpacity="0.15" />
                <stop offset="30%" stopColor={AMBER} />
                <stop offset="70%" stopColor={EMERALD} />
                <stop offset="100%" stopColor={EMERALD} stopOpacity="0.15" />
              </linearGradient>
              <filter id="beam-glow" filterUnits="userSpaceOnUse" x="0" y="0" width={VB_WIDTH} height={model.height}>
                <feGaussianBlur stdDeviation="3.4" />
              </filter>
              <filter id="soft-glow" filterUnits="userSpaceOnUse" x="0" y="0" width={VB_WIDTH} height={model.height}>
                <feGaussianBlur stdDeviation="6" />
              </filter>
            </defs>

            {/* Optical chamber: dot grid and one aura per column; the sink aura turns emerald once gated. */}
            <rect width={VB_WIDTH} height={model.height} fill="url(#g-dots)" />
            <ellipse cx={COLUMN_X.untrusted_input} cy={midY} rx={190} ry={model.height * 0.62} fill="url(#aura-cyan)" />
            <ellipse cx={COLUMN_X.private_data} cy={midY} rx={190} ry={model.height * 0.62} fill="url(#aura-amber)" />
            <ellipse
              cx={COLUMN_X.exfiltration_sink}
              cy={midY}
              rx={200}
              ry={model.height * 0.64}
              fill="url(#aura-crimson)"
              className="transition-opacity duration-500"
              opacity={isAfter ? 0 : 1}
            />
            <ellipse
              cx={COLUMN_X.exfiltration_sink}
              cy={midY}
              rx={200}
              ry={model.height * 0.64}
              fill="url(#aura-emerald)"
              className="transition-opacity duration-500"
              opacity={isAfter ? 1 : 0}
            />

            {COLUMN_ROLES.map((role) => {
              const count = model.nodes.filter((n) => n.role === role).length;
              const left = COLUMN_X[role] - NODE_W / 2;
              const color = isAfter && role === "exfiltration_sink" ? EMERALD : ROLE_COLOR[role];
              return (
                <g key={role}>
                  <text x={left} y={24} fill="#e6ebf5" fontSize="13" fontWeight="600" className="font-sans">
                    {COLUMN_TITLES[role]}
                  </text>
                  <text x={left + NODE_W} y={24} textAnchor="end" fill="#5d6880" fontSize="10.5" className="font-mono">
                    {count} {count === 1 ? "server" : "servers"}
                  </text>
                  <line x1={left} x2={left + NODE_W} y1={35} y2={35} stroke="rgba(255,255,255,0.07)" />
                  <line x1={left} x2={left + 28} y1={35} y2={35} stroke={color} strokeWidth="2" strokeLinecap="round" />
                </g>
              );
            })}

            {/* Layer 1: static glow (blur once, never animated). */}
            <g filter="url(#beam-glow)" pointerEvents="none">
              {model.edges.map((edge) => {
                const state: BeamState = isAfter ? edge.after : "leak";
                if (state === "dead") return null;
                const width = 1.4 + Math.min(2.2, edge.pathIds.length * 0.35);
                return (
                  <path
                    key={edge.key}
                    d={state === "stopped" ? curveTo(edge) : fullBeam(edge)}
                    fill="none"
                    stroke={`url(#beam-${edge.corridor})`}
                    strokeWidth={width + 4}
                    opacity={0.24 * dim(lit?.edges.has(edge.key) ?? false)}
                    className="graph-fade"
                  />
                );
              })}
            </g>

            {/* Layer 2: crisp optical core; Layer 3: light unfiltered pulses (Before Policy only). */}
            {model.edges.map((edge) => {
              const state: BeamState = isAfter ? edge.after : "leak";
              const width = 1.4 + Math.min(2.2, edge.pathIds.length * 0.35);
              const { xIn, xShield, y2 } = beamEnds(edge);
              const on = lit?.edges.has(edge.key) ?? false;
              return (
                <g
                  key={edge.key}
                  opacity={dim(on)}
                  className="graph-fade"
                  onMouseEnter={() => setHover({ kind: "edge", key: edge.key })}
                  onMouseLeave={() => setHover(null)}
                >
                  <title>{`${edge.from.server.name} → ${edge.to.server.name}: ${edge.pathIds.length} chain${
                    edge.pathIds.length === 1 ? "" : "s"
                  }, ${state === "leak" ? "active" : state === "stopped" ? "stopped at the human gate" : state === "approach" ? "cut further downstream" : "severed upstream"}`}</title>
                  {state === "dead" ? (
                    <path d={fullBeam(edge)} fill="none" stroke={EMERALD} strokeOpacity="0.35" strokeWidth="1.2" strokeDasharray="2 5" />
                  ) : (
                    <>
                      <path
                        d={state === "stopped" ? curveTo(edge) : fullBeam(edge)}
                        fill="none"
                        stroke={`url(#beam-${edge.corridor})`}
                        strokeWidth={width}
                        strokeOpacity={state === "approach" ? 0.62 : 0.88}
                        strokeLinecap="round"
                      />
                      {state === "leak" && (
                        <path
                          d={fullBeam(edge)}
                          fill="none"
                          stroke="#ffffff"
                          strokeOpacity="0.6"
                          strokeWidth={Math.max(1.2, width - 0.6)}
                          className="beam-pulse"
                        />
                      )}
                      {state === "stopped" && (
                        <>
                          <circle cx={xShield - 5} cy={y2} r={2.6} fill={AMBER} />
                          <path
                            d={`M ${xShield + 4} ${y2} L ${xIn - 4} ${y2}`}
                            stroke={EMERALD}
                            strokeOpacity="0.75"
                            strokeWidth="1.2"
                            strokeDasharray="2 3"
                          />
                        </>
                      )}
                    </>
                  )}
                  {/* Wide invisible hit area so thin beams are easy to hover. */}
                  <path d={fullBeam(edge)} fill="none" stroke="transparent" strokeWidth="12" pointerEvents="stroke" />
                </g>
              );
            })}

            {/* Min-Cut shields: one optical plane per enforced gate, in the corridor right before its input port. */}
            {isAfter &&
              model.nodes
                .filter((node) => model.gateNodeKeys.has(node.key))
                .map((node) => {
                  const gap = node.role === "untrusted_input" ? 14 : SHIELD_GAP;
                  const x = node.cx - NODE_W / 2 - gap;
                  const top = node.cy - NODE_H / 2 + 2;
                  const h = NODE_H - 4;
                  return (
                    <g key={`shield-${node.key}`} pointerEvents="none" opacity={dim(lit?.nodes.has(node.key) ?? false)} className="graph-fade">
                      <rect x={x - 9} y={top} width={18} height={h} rx={9} fill={EMERALD} opacity="0.35" filter="url(#soft-glow)" className="shield-breathe" />
                      <rect x={x - 2.5} y={top} width={5} height={h} rx={2.5} fill="url(#shield-core)" />
                      <line x1={x} x2={x} y1={top + 8} y2={top + h - 8} stroke="#ffffff" strokeOpacity="0.7" strokeWidth="0.8" />
                      <text x={x} y={top - 5} textAnchor="middle" fill={EMERALD} fontSize="9" fontWeight="600" className="font-mono">
                        0 B
                      </text>
                    </g>
                  );
                })}

            {model.nodes.map((node) => {
              const gate = isAfter && model.gateNodeKeys.has(node.key);
              const guarded = isAfter && node.role === "exfiltration_sink" && model.protectedSinkKeys.has(node.key);
              const selected = selectedServerId === node.server.id;
              const on = lit?.nodes.has(node.key) ?? false;
              const edgeColor = guarded || gate ? EMERALD : ROLE_COLOR[node.role];
              const wk = node.server.wellknown;
              const x = node.cx - NODE_W / 2;
              const y = node.cy - NODE_H / 2;
              const toggle = () => onSelectServer(selected ? null : node.server.id);
              const stroke = selected
                ? "#e6ebf5"
                : gate
                  ? "rgba(16,185,129,0.7)"
                  : node.pathCount > 0 && !isAfter
                    ? `${ROLE_COLOR[node.role]}55`
                    : "rgba(255,255,255,0.11)";
              const meta = `${node.server.transport.toUpperCase()} · ${node.pathCount} path${node.pathCount === 1 ? "" : "s"}${
                node.server.readOnlyHint ? " · RO" : ""
              }`;

              return (
                <g
                  key={node.key}
                  role="button"
                  tabIndex={0}
                  aria-pressed={selected}
                  aria-label={`${node.server.name}, ${ROLE_META[node.role].label}, ${node.pathCount} chains${gate ? ", human approval gate" : ""}`}
                  onClick={toggle}
                  onKeyDown={(e) => onActivate(e, toggle)}
                  onMouseEnter={() => setHover({ kind: "node", key: node.key })}
                  onMouseLeave={() => setHover(null)}
                  onFocus={() => setHover({ kind: "node", key: node.key })}
                  onBlur={() => setHover(null)}
                  opacity={dim(on)}
                  className="graph-fade cursor-pointer outline-none [&:focus-visible>.node-body]:stroke-sky-300 [&:focus-visible>.node-body]:[stroke-width:2]"
                >
                  <title>{`${node.server.name}: click to inspect evidence`}</title>
                  {guarded && (
                    <g pointerEvents="none" className="transition-opacity duration-500">
                      <rect x={x - 5} y={y - 5} width={NODE_W + 10} height={NODE_H + 10} rx={12} fill="none" stroke={EMERALD} strokeOpacity="0.4" />
                      <rect x={x - 9.5} y={y - 9.5} width={NODE_W + 19} height={NODE_H + 19} rx={16} fill="none" stroke={EMERALD} strokeOpacity="0.16" />
                    </g>
                  )}
                  <rect
                    className="node-body"
                    x={x}
                    y={y}
                    width={NODE_W}
                    height={NODE_H}
                    rx={8}
                    fill={gate ? "url(#node-fill-gate)" : "url(#node-fill)"}
                    stroke={stroke}
                    strokeWidth={selected ? 1.6 : 1}
                  />
                  <line x1={x + 9} x2={x + NODE_W - 9} y1={y + 0.9} y2={y + 0.9} stroke="#ffffff" strokeOpacity="0.13" />
                  <rect x={x + 0.5} y={y + 10} width={2.5} height={NODE_H - 20} rx={1.25} fill={edgeColor} />
                  <text x={x + 14} y={y + 25} fill="#e6ebf5" fontSize="13.5" fontWeight="600" className="font-sans">
                    {fitName(node.server.name, wk ? NODE_W - 14 - 54 : NODE_W - 28, 13.5)}
                  </text>
                  <text x={x + 14} y={y + 45} fill="#8d99ae" fontSize="10.5" className="font-mono">
                    {meta}
                  </text>

                  {node.role !== "untrusted_input" && (
                    <circle cx={x} cy={node.cy} r={3.5} fill="#05080f" stroke={edgeColor} strokeWidth="1.3" />
                  )}
                  {node.role !== "exfiltration_sink" && (
                    <circle cx={x + NODE_W} cy={node.cy} r={3.5} fill="#05080f" stroke={edgeColor} strokeWidth="1.3" />
                  )}

                  {wk && (
                    <g transform={`translate(${x + NODE_W - 46} ${y + 10})`}>
                      <rect
                        width={36}
                        height={16}
                        rx={4}
                        fill={wk.claimVerified ? "#062a20" : "#111827"}
                        stroke={wk.claimVerified ? EMERALD : "#5d6880"}
                        strokeOpacity="0.8"
                      />
                      <text x={18} y={11.5} textAnchor="middle" fill={wk.claimVerified ? EMERALD : "#8d99ae"} fontSize="9" fontWeight="600" className="font-mono">
                        {wk.claimVerified ? "WK ✓" : "WK"}
                      </text>
                      <title>{`Wellknown: ${wk.handle}, ${wk.status}, ${wk.claimVerified ? "ownership verified" : "unverified"}`}</title>
                    </g>
                  )}

                  {gate && (
                    <g transform={`translate(${x + 12} ${y - 9})`} pointerEvents="none">
                      <rect width={78} height={17} rx={8.5} fill="#0a1512" stroke={AMBER} strokeOpacity="0.85" />
                      <circle cx={10} cy={8.5} r={2.6} fill={AMBER} />
                      <text x={44} y={12} textAnchor="middle" fill="#fcd34d" fontSize="10" fontWeight="600" className="font-sans">
                        Human gate
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {!hasPaths && (
              <g pointerEvents="none">
                <rect x={VB_WIDTH / 2 - 190} y={model.height / 2 - 16} width={380} height={34} rx={17} fill="#05080f" stroke={EMERALD} strokeOpacity="0.6" />
                <text x={VB_WIDTH / 2} y={model.height / 2 + 5} textAnchor="middle" fill={EMERALD} fontSize="13" fontWeight="600" className="font-sans">
                  No complete trifecta: 0 exfiltration chains
                </text>
              </g>
            )}
          </svg>
        )}
      </div>

      {certificate && (
        <div className="flex min-w-0 flex-col gap-1.5">
          <button
            type="button"
            aria-pressed={showCert}
            disabled={witnessIds.length === 0}
            onClick={() => setCertOn((on) => !on)}
            title={certificate.explanation}
            className={`inline-flex max-w-full items-center gap-2 self-start rounded-lg border px-2.5 py-1.5 text-left text-[12.5px] font-medium transition-colors disabled:cursor-default ${
              certificate.proven
                ? showCert
                  ? "border-safe/70 bg-safe/15 text-emerald-100"
                  : "border-safe/35 bg-safe/[0.07] text-emerald-200 hover:border-safe/60 hover:bg-safe/[0.12]"
                : "border-gate/40 bg-gate/[0.07] text-amber-200"
            }`}
          >
            <BadgeCheck aria-hidden="true" className="size-4 shrink-0" />
            <span className="min-w-0 truncate">
              {certificate.method === "disjoint_packing"
                ? `Proven optimal · ${certificate.lowerBound} server-disjoint chain${certificate.lowerBound === 1 ? "" : "s"}`
                : certificate.method === "exhaustive_search"
                  ? "Proven optimal · exact search"
                  : `Greedy cut · at least ${certificate.lowerBound} gate${certificate.lowerBound === 1 ? "" : "s"} needed`}
            </span>
            {witnessIds.length > 0 && (
              <span className="hidden shrink-0 text-[11.5px] font-normal opacity-70 sm:inline">
                {showCert ? "Hide witnesses" : "Show why"}
              </span>
            )}
          </button>
          {showCert && (
            <div role="status" className="rounded-lg border border-safe/25 bg-safe/[0.05] px-3 py-2 text-[12.5px] leading-snug text-ink-muted">
              <p className="text-ink">{certificate.explanation}</p>
              <ul className="mt-1.5 flex flex-col gap-0.5">
                {witnessIds.map((id, index) => (
                  <li key={id} className="min-w-0 truncate">
                    <span className="text-ink-faint">Chain {index + 1}: </span>
                    <span translate="no" className="font-mono text-[11.5px] text-ink">
                      {model.keysByPath.get(id)?.chain}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Focus & legend bar: a quiet legend at rest, a live trace on hover or selection. */}
      <div aria-live="polite" className="flex min-h-[22px] flex-wrap items-center justify-between gap-x-4 gap-y-1.5 text-[12px] text-ink-muted">
        {focusLine ? (
          <p className="min-w-0 truncate">
            <span translate="no" className="font-mono text-[11.5px] text-ink">
              {focusLine.subject}
            </span>
            <span className="text-ink-faint"> · </span>
            <span className="tabular-nums">
              {focusLine.count} chain{focusLine.count === 1 ? "" : "s"}
            </span>
            {focusLine.example && (
              <>
                {" "}
                (e.g.{" "}
                <span translate="no" className="font-mono text-[11.5px] text-ink-muted">
                  {focusLine.example}
                </span>
                )
              </>
            )}
            <span className="text-ink-faint">{!hover && selectedServerId ? " · Click again or press Esc to close" : " · Click to inspect evidence"}</span>
          </p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="h-[3px] w-6 rounded-full bg-[linear-gradient(90deg,#38bdf8,#f59e0b,#f43f5e)]" />
                Active chain
              </span>
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="h-3 w-[4px] rounded-full bg-[linear-gradient(180deg,#f59e0b,#10b981)]" />
                Min-Cut gate
              </span>
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="w-6 border-t border-dashed border-safe" />
                Contained
              </span>
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="rounded-[4px] border border-safe px-1 font-mono text-[9px] leading-[14px] text-emerald-400">
                  WK ✓
                </span>
                Wellknown verified
              </span>
            </div>
            <span className="text-ink-faint">
              {analysis.attackPathsTruncated
                ? `Drawing the top ${analysis.attackPaths.length} of ${analysis.totalAttackPaths} paths`
                : "Hover to trace a chain, click to inspect evidence"}
            </span>
          </>
        )}
      </div>

      {model.inertServers.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[12px] text-ink-faint">No taint role</span>
          {model.inertServers.map((server) => (
            <button
              key={server.id}
              type="button"
              translate="no"
              onClick={() => onSelectServer(selectedServerId === server.id ? null : server.id)}
              className={`rounded-[5px] border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                selectedServerId === server.id ? "border-ink text-ink" : "border-line-strong text-ink-muted hover:text-ink"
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
