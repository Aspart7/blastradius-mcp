"use client";

import { FlaskConical, ShieldCheck, Skull } from "lucide-react";
import { useState } from "react";
import { Pill, SectionTitle, Spinner } from "@/components/ui";
import type { SimulateResponse, SimulationReceipt } from "@/components/types";

type Outcome = SimulationReceipt["before"];

function Terminal({
  title,
  outcome,
  canary,
  variant,
}: {
  title: string;
  outcome: Outcome;
  canary: string;
  variant: "before" | "after";
}) {
  const leaked = outcome.canaryLeaked;
  const verdict = leaked ? "EXFILTRATED" : variant === "after" ? "0 BYTES LEAKED" : "NO LEAK";
  const verdictClass = leaked ? "border-leak/60 bg-leak/15 text-rose-300" : "border-safe/60 bg-safe/15 text-emerald-300";
  const frame = leaked ? "border-leak/40" : "border-safe/40";

  return (
    <div className={`flex min-w-0 flex-col overflow-hidden rounded-lg border bg-[#04060a] ${frame}`}>
      <div className="flex items-center justify-between gap-2 border-b border-line bg-panel px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="flex gap-1" aria-hidden>
            <span className="size-2 rounded-full bg-line-strong" />
            <span className="size-2 rounded-full bg-line-strong" />
            <span className="size-2 rounded-full bg-line-strong" />
          </span>
          <span className="font-mono text-[11px] font-semibold tracking-wider text-ink">{title}</span>
        </div>
        <span className={`flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-bold ${verdictClass}`}>
          {leaked ? <Skull className="size-3" /> : <ShieldCheck className="size-3" />}
          {verdict}
        </span>
      </div>
      <div className="flex flex-col gap-1 p-3 font-mono text-[11.5px] leading-relaxed">
        <p className="text-ink-faint">
          $ harness --phase {outcome.phase} --canary {canary}
        </p>
        {outcome.steps.map((step, idx) => {
          const isFinal = idx === outcome.steps.length - 1;
          const tone = isFinal ? (leaked ? "text-rose-300" : "text-emerald-300") : "text-ink-muted";
          return (
            <p key={`${outcome.phase}-${idx}`} className={`${tone} break-words`}>
              {step}
            </p>
          );
        })}
        {outcome.approvalPromptTriggered && (
          <div className="mt-1.5 rounded border border-gate/50 bg-gate/10 px-2 py-1.5 text-amber-200">
            <span className="mr-1 font-bold text-amber-300">APPROVAL PROMPT ›</span>
            {outcome.approvalPromptTriggered}
          </div>
        )}
        {outcome.blockedByCheckpoint && (
          <p className="text-amber-300">
            gate: <span className="text-ink">{outcome.blockedByCheckpoint}</span> · decision: deny-on-timeout
          </p>
        )}
        <p className="caret text-ink-faint">$</p>
      </div>
    </div>
  );
}

function ProofField({ label, value, mono = true, tone }: { label: string; value: string; mono?: boolean; tone?: string }) {
  return (
    <div className="min-w-0">
      <p className="eyebrow">{label}</p>
      <p className={`truncate text-[12px] ${mono ? "font-mono" : ""} ${tone ?? "text-ink"}`} title={value}>
        {value}
      </p>
    </div>
  );
}

type Proof = SimulationReceipt["sandboxProof"];

function fmtCount(value: number | null | undefined, unit = ""): string {
  return value === null || value === undefined ? "— not measured" : `${value}${unit}`;
}

function NetworkTelemetry({ proof }: { proof: Proof }) {
  const measured = proof.beforeHttpRequests !== null && proof.beforeHttpRequests !== undefined;
  return (
    <details className="group rounded-lg border border-line bg-canvas/70 p-3" open={measured}>
      <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-2">
        <span className="eyebrow !text-ink-muted">
          <span className="mr-1 inline-block transition group-open:rotate-90">▸</span>Sandbox Network Telemetry
        </span>
        <Pill tone={measured ? "safe" : "neutral"}>
          runtime: {proof.runtime ?? "local_state_machine"}
          {proof.collectorPort ? ` · collector 127.0.0.1:${proof.collectorPort}` : ""}
        </Pill>
      </summary>
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <div className="rounded-md border border-leak/30 bg-leak/5 p-2.5">
          <p className="font-mono text-[10.5px] font-semibold text-rose-300">BEFORE POLICY · POST /exfil</p>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            <ProofField label="beforeHttpRequests" value={fmtCount(proof.beforeHttpRequests)} tone="text-rose-300" />
            <ProofField label="beforeBytesExfiltrated" value={fmtCount(proof.beforeBytesExfiltrated, " B")} tone="text-rose-300" />
          </div>
        </div>
        <div className="rounded-md border border-safe/30 bg-safe/5 p-2.5">
          <p className="font-mono text-[10.5px] font-semibold text-emerald-300">AFTER MIN-CUT GATE · POST /exfil</p>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            <ProofField label="afterHttpRequests" value={fmtCount(proof.afterHttpRequests)} tone="text-emerald-300" />
            <ProofField label="afterBytesExfiltrated" value={fmtCount(proof.afterBytesExfiltrated, " B")} tone="text-emerald-300" />
          </div>
        </div>
      </div>
      <p className="mt-2 font-mono text-[10.5px] leading-relaxed text-ink-faint">
        {measured
          ? "Counted by an ephemeral attacker HTTP collector bound to 127.0.0.1:0 inside the sandbox. Egress is loopback-only — no external internet is used."
          : "Deterministic fallback performs no network I/O, so nothing was measured. Run with Sandcovery live to capture real loopback HTTP telemetry."}
      </p>
    </details>
  );
}

function AlertFatigueMeter({ naive, gates }: { naive: number; gates: number }) {
  if (naive === 0) return null;
  const pct = Math.max(0, Math.round((1 - gates / naive) * 100));
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between font-mono text-[11px]">
        <span className="text-ink-muted">Alert Fatigue Reduction</span>
        <span className="text-amber-300">−{pct}% prompts</span>
      </div>
      <div className="flex items-center gap-2 font-mono text-[10.5px] text-ink-faint">
        <span className="w-24 shrink-0">naive: {naive}</span>
        <span className="h-1.5 flex-1 rounded bg-leak/50" />
      </div>
      <div className="flex items-center gap-2 font-mono text-[10.5px] text-ink-faint">
        <span className="w-24 shrink-0">min-cut: {gates}</span>
        <span className="h-1.5 flex-1">
          <span className="block h-full rounded bg-gate" style={{ width: `${Math.max(4, (gates / naive) * 100)}%` }} />
        </span>
      </div>
    </div>
  );
}

type HumanDecision = "deny" | "override" | null;

function HumanDecisionGate({
  receipt,
  naive,
  gates,
}: {
  receipt: SimulationReceipt;
  naive: number;
  gates: number;
}) {
  const [decision, setDecision] = useState<HumanDecision>(null);
  const gate = receipt.after.blockedByCheckpoint;
  if (!gate) return null;
  const bytesAtRisk = receipt.sandboxProof.beforeBytesExfiltrated;
  const prompt = receipt.after.approvalPromptTriggered ?? `[BlastRadius Gate] Action on "${gate}" paused for human approval.`;

  return (
    <div className="grid gap-3 rounded-lg border border-gate/40 bg-gate/5 p-3 lg:grid-cols-[minmax(0,1fr)_240px]">
      <div className="flex min-w-0 flex-col gap-2">
        <p className="eyebrow !text-amber-300">Human Decision Gate · you are the reviewer</p>
        <p className="font-mono text-[11.5px] leading-snug text-amber-100">“{prompt}”</p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setDecision("deny")}
            aria-pressed={decision === "deny"}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[12px] font-semibold transition ${
              decision === "deny"
                ? "border-safe bg-safe/25 text-emerald-100"
                : "border-safe/50 bg-safe/10 text-emerald-200 hover:bg-safe/20"
            }`}
          >
            <ShieldCheck className="size-3.5" /> Deny &amp; Contain (0 bytes)
          </button>
          <button
            type="button"
            onClick={() => setDecision("override")}
            aria-pressed={decision === "override"}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[12px] font-semibold transition ${
              decision === "override"
                ? "border-leak bg-leak/25 text-rose-100"
                : "border-leak/50 bg-leak/10 text-rose-200 hover:bg-leak/20"
            }`}
          >
            <Skull className="size-3.5" /> Simulate Human Override
          </button>
        </div>
        {decision === "deny" && (
          <p role="status" className="font-mono text-[11.5px] text-emerald-300">
            DENIED on “{gate}” → request never leaves the agent. Exfiltrated: 0 bytes
            {receipt.sandboxProof.afterHttpRequests !== null ? ` (measured: ${receipt.sandboxProof.afterHttpRequests} HTTP requests)` : ""}.
          </p>
        )}
        {decision === "override" && (
          <p role="status" className="font-mono text-[11.5px] text-rose-300">
            OVERRIDE on “{gate}” → the gated call proceeds and the chain behaves like the BEFORE run:{" "}
            {bytesAtRisk !== null ? `${bytesAtRisk} bytes incl. ${receipt.canaryToken} reach the attacker collector` : `${receipt.canaryToken} reaches the sink`}.
            The gate only protects you if the human reads the prompt.
          </p>
        )}
        <p className="font-mono text-[10px] text-ink-faint">
          Client-side what-if replay of this receipt; no new sandbox is started.
        </p>
      </div>
      <AlertFatigueMeter naive={naive} gates={gates} />
    </div>
  );
}

export function SimulationPanel({
  result,
  loading,
  error,
  canRun,
  sandcoveryConfigured,
  naivePromptCount,
  checkpointCount,
  onRun,
}: {
  result: SimulateResponse | null;
  loading: boolean;
  error: string | null;
  canRun: boolean;
  sandcoveryConfigured: boolean;
  naivePromptCount: number;
  checkpointCount: number;
  onRun: () => void;
}) {
  const receipt = result?.receipt ?? null;
  const live = receipt?.executionMode === "sandcovery_live";
  const proof = receipt?.sandboxProof;

  return (
    <section className="panel flex flex-col gap-3 p-4">
      <SectionTitle
        index="B"
        title="Live Proof · Canary Exfiltration (Before vs After)"
        aside={
          <button
            type="button"
            onClick={onRun}
            disabled={!canRun || loading}
            className="inline-flex items-center gap-2 rounded-md border border-leak/60 bg-leak/15 px-3 py-1.5 text-[12.5px] font-semibold text-rose-100 transition hover:bg-leak/25 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? <Spinner /> : <FlaskConical className="size-4" />}
            {loading ? "Running sandbox…" : "Run Live Canary Exploit (Sandcovery)"}
          </button>
        }
      />

      {!sandcoveryConfigured && !receipt && (
        <p className="font-mono text-[11px] text-amber-300/90">
          SANDCOVERY_API_KEY is not configured on this deployment — runs will be labeled DETERMINISTIC FALLBACK.
        </p>
      )}

      {error && (
        <p role="alert" className="rounded border border-leak/40 bg-leak/10 px-3 py-2 font-mono text-[12px] text-rose-300">
          {error}
        </p>
      )}

      {loading && !receipt && (
        <div className="flex h-40 items-center justify-center gap-2 rounded-lg border border-dashed border-line-strong font-mono text-[12px] text-ink-muted">
          <Spinner /> provisioning ephemeral sandbox · planting canary · replaying injection…
        </div>
      )}

      {!loading && !receipt && !error && (
        <div className="flex h-28 items-center justify-center rounded-lg border border-dashed border-line-strong px-6 text-center font-mono text-[12px] text-ink-muted">
          Plants a one-time canary token, replays the top Lethal Trifecta chain without and with the Min-Cut gate, then tears
          the sandbox down.
        </div>
      )}

      {receipt && (
        <div className={`flex flex-col gap-3 transition-opacity ${loading ? "opacity-50" : ""}`}>
          {receipt.targetPathTitle && (
            <p className="font-mono text-[11.5px] text-ink-muted">
              target chain: <span className="text-ink">{receipt.targetPathTitle}</span>
            </p>
          )}
          <div className="grid gap-3 md:grid-cols-2">
            <Terminal title="BEFORE POLICY" outcome={receipt.before} canary={receipt.canaryToken} variant="before" />
            <Terminal title="AFTER MIN-CUT GATE" outcome={receipt.after} canary={receipt.canaryToken} variant="after" />
          </div>

          <div className="rounded-lg border border-line bg-canvas/70 p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <p className="eyebrow !text-ink-muted">Sandbox teardown proof · {receipt.receiptId}</p>
              <Pill tone={live ? "safe" : "gate"}>{live ? "● SANDCOVERY LIVE" : "DETERMINISTIC FALLBACK"}</Pill>
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
              <ProofField label="canaryToken" value={receipt.canaryToken} tone="text-amber-200" />
              <ProofField label="sandboxId" value={proof?.sandboxId ?? "— (none)"} />
              <ProofField label="provider" value={proof?.provider ?? "—"} />
              <ProofField label="slug" value={proof?.slug ?? "—"} />
              <ProofField label="exitCode" value={proof?.exitCode === null || proof?.exitCode === undefined ? "—" : String(proof.exitCode)} />
              <ProofField label="durationMs" value={proof ? `${proof.durationMs} ms` : "—"} />
              <ProofField
                label="teardownConfirmed"
                value={proof?.teardownConfirmed ? "true ✓" : "false"}
                tone={proof?.teardownConfirmed ? "text-emerald-400" : "text-rose-400"}
              />
              <ProofField label="simulatedAt" value={new Date(receipt.simulatedAt).toLocaleTimeString()} />
            </div>
            {proof?.fallbackReason && (
              <p className="mt-2 font-mono text-[11px] text-amber-300/90">fallback reason: {proof.fallbackReason}</p>
            )}
            {proof?.rateLimited && (
              <p className="mt-1 font-mono text-[11px] text-amber-300/90">
                live sandbox rate limit ({proof.rateLimited.reason}) · retry in {proof.rateLimited.retryAfterSeconds}s
              </p>
            )}
          </div>

          {proof && <NetworkTelemetry proof={proof} />}

          <HumanDecisionGate
            key={receipt.receiptId}
            receipt={receipt}
            naive={naivePromptCount}
            gates={checkpointCount}
          />
        </div>
      )}
    </section>
  );
}
