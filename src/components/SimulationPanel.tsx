"use client";

import { FlaskConical, ShieldCheck, Skull } from "lucide-react";
import { useState } from "react";
import { Pill, SectionTitle, Spinner } from "@/components/ui";
import type { SimulateResponse, SimulationReceipt } from "@/components/types";
import verifiedRun from "@/data/verified-live-run.json";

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
  const frame = leaked
    ? "border-leak/40 shadow-[0_0_0_1px_rgba(244,63,94,0.06),0_12px_32px_-18px_rgba(244,63,94,0.55)]"
    : "border-safe/40 shadow-[0_0_0_1px_rgba(16,185,129,0.06),0_12px_32px_-18px_rgba(16,185,129,0.55)]";

  return (
    <div className={`flex min-w-0 flex-col overflow-hidden rounded-[10px] border bg-[#05070c] ${frame}`}>
      <div className="flex items-center justify-between gap-2 border-b border-line bg-rail px-3 py-2 shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]">
        <div className="flex items-center gap-2">
          <span className="flex gap-1" aria-hidden="true">
            <span className="size-2 rounded-full bg-white/15" />
            <span className="size-2 rounded-full bg-white/15" />
            <span className="size-2 rounded-full bg-white/15" />
          </span>
          <span className="font-mono text-[11px] font-semibold tracking-wider text-ink">{title}</span>
        </div>
        <span className={`flex items-center gap-1 rounded-[5px] border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold tracking-[0.04em] ${verdictClass}`}>
          {leaked ? <Skull aria-hidden="true" className="size-3" /> : <ShieldCheck aria-hidden="true" className="size-3" />}
          {verdict}
        </span>
      </div>
      <div translate="no" className="scroll-thin flex flex-col gap-1 overflow-x-auto p-3 font-mono text-[11.5px] leading-relaxed">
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
          <div className="mt-1.5 rounded-r-md border-l-2 border-gate bg-gate/10 py-1.5 pr-2 pl-2.5 text-amber-100">
            <span className="mr-1 font-semibold text-amber-300">APPROVAL PROMPT ›</span>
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
      <p translate="no" className="font-mono text-[10.5px] text-ink-faint">
        {label}
      </p>
      <p translate="no" className={`truncate text-[12px] tabular-nums ${mono ? "font-mono" : ""} ${tone ?? "text-ink"}`} title={value}>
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
    <details className="group surface-well p-3" open={measured}>
      <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-2">
        <span className="text-[13px] font-medium text-ink">
          <span aria-hidden="true" className="mr-1.5 inline-block text-ink-faint transition-transform group-open:rotate-90">▸</span>
          Sandbox Network Telemetry
        </span>
        <Pill tone={measured ? "safe" : "neutral"}>
          runtime: {proof.runtime ?? "local_state_machine"}
          {proof.collectorPort ? ` · collector 127.0.0.1:${proof.collectorPort}` : ""}
        </Pill>
      </summary>
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-leak/30 bg-leak/5 p-2.5">
          <p translate="no" className="font-mono text-[10.5px] font-semibold text-rose-300">BEFORE POLICY · POST /exfil</p>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            <ProofField label="beforeHttpRequests" value={fmtCount(proof.beforeHttpRequests)} tone="text-rose-300" />
            <ProofField label="beforeBytesExfiltrated" value={fmtCount(proof.beforeBytesExfiltrated, " B")} tone="text-rose-300" />
          </div>
        </div>
        <div className="rounded-lg border border-safe/30 bg-safe/5 p-2.5">
          <p translate="no" className="font-mono text-[10.5px] font-semibold text-emerald-300">AFTER MIN-CUT GATE · POST /exfil</p>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            <ProofField label="afterHttpRequests" value={fmtCount(proof.afterHttpRequests)} tone="text-emerald-300" />
            <ProofField label="afterBytesExfiltrated" value={fmtCount(proof.afterBytesExfiltrated, " B")} tone="text-emerald-300" />
          </div>
        </div>
      </div>
      <p className="mt-2 text-[12px] leading-relaxed text-ink-faint">
        {measured
          ? "Counted by an ephemeral attacker HTTP collector bound to 127.0.0.1:0 inside the sandbox. Egress is loopback-only; no external internet is used."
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
      <div className="flex items-center justify-between text-[12.5px]">
        <span className="font-medium text-ink">Alert fatigue reduction</span>
        <span className="font-[family-name:var(--font-display)] text-[16px] font-semibold text-amber-300 tabular-nums">−{pct}% prompts</span>
      </div>
      <div className="flex items-center gap-2 text-[12px] text-ink-faint tabular-nums">
        <span className="w-24 shrink-0">Naive: {naive}</span>
        <span className="h-1.5 flex-1 rounded-full bg-leak/50" />
      </div>
      <div className="flex items-center gap-2 text-[12px] text-ink-faint tabular-nums">
        <span className="w-24 shrink-0">Min-Cut: {gates}</span>
        <span className="h-1.5 flex-1">
          <span className="block h-full rounded-full bg-gate" style={{ width: `${Math.max(4, (gates / naive) * 100)}%` }} />
        </span>
      </div>
    </div>
  );
}

type HumanDecision = "deny" | "override" | null;

const VERIFIED_AT = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});

/** A recorded sandcovery_live run, labeled as such; the button below always starts a fresh sandbox. */
function LastVerifiedRun() {
  if (verifiedRun.executionMode !== "sandcovery_live" || !verifiedRun.teardownConfirmed) return null;
  return (
    <p
      className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-safe/25 bg-safe/[0.05] px-3 py-2 text-[12.5px] text-ink-muted"
      title={`Receipt ${verifiedRun.receiptId}, ${verifiedRun.targetPathTitle}, Engineering Copilot preset`}
    >
      <span className="font-medium text-emerald-200">Last verified live run</span>
      <span className="tabular-nums">{VERIFIED_AT.format(new Date(verifiedRun.simulatedAt))} UTC</span>
      <span translate="no" className="max-w-full truncate font-mono text-[11px] text-ink">
        {verifiedRun.sandboxId}
      </span>
      <span className="tabular-nums">
        <span className="text-rose-300">{verifiedRun.beforeBytesExfiltrated} B</span> →{" "}
        <span className="text-emerald-300">{verifiedRun.afterBytesExfiltrated} B</span>
      </span>
      <span translate="no" className="font-mono text-[11px] text-emerald-400">
        teardownConfirmed: true ✓
      </span>
    </p>
  );
}

const TIME_FORMAT = new Intl.DateTimeFormat("en-US", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
  timeZoneName: "short",
});

const BLUEPRINT = [
  {
    title: "Plant one-time canary",
    body: "A fresh token stands in for the private data the chain reads.",
    tone: "border-gate/60 text-amber-300",
  },
  {
    title: "Replay 3-server chain",
    body: "The injected instruction runs once without and once with the Min-Cut gate.",
    tone: "border-leak/60 text-rose-300",
  },
  {
    title: "Loopback proof & teardown",
    body: "A loopback collector counts bytes out, then the sandbox is deleted.",
    tone: "border-safe/60 text-emerald-300",
  },
] as const;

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
    <div className="grid gap-4 rounded-[10px] border border-gate/35 bg-gate/[0.05] p-3.5 lg:grid-cols-[minmax(0,1fr)_240px]">
      <div className="flex min-w-0 flex-col gap-2">
        <p className="text-[13px] font-semibold text-amber-200">
          Human decision gate <span className="font-normal text-amber-200/70">(you are the reviewer)</span>
        </p>
        <p className="border-l-2 border-gate/70 pl-2.5 font-mono text-[11.5px] leading-snug text-amber-100">“{prompt}”</p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setDecision("deny")}
            aria-pressed={decision === "deny"}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[12.5px] font-semibold transition-colors ${
              decision === "deny"
                ? "border-safe bg-safe/25 text-emerald-100"
                : "border-safe/50 bg-safe/10 text-emerald-200 hover:bg-safe/20"
            }`}
          >
            <ShieldCheck aria-hidden="true" className="size-3.5" /> Deny &amp; Contain (0 bytes)
          </button>
          <button
            type="button"
            onClick={() => setDecision("override")}
            aria-pressed={decision === "override"}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[12.5px] font-semibold transition-colors ${
              decision === "override"
                ? "border-leak bg-leak/25 text-rose-100"
                : "border-leak/50 bg-leak/10 text-rose-200 hover:bg-leak/20"
            }`}
          >
            <Skull aria-hidden="true" className="size-3.5" /> Simulate Human Override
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
        <p className="text-[11.5px] text-ink-faint">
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
    <section aria-labelledby="proof-title" className="surface-stage flex flex-col gap-3 p-3.5">
      <SectionTitle
        id="proof-title"
        title="Live canary proof"
        description="Replays the most compositional chain before and after the Min-Cut gate, in an ephemeral sandbox."
        aside={
          <button
            type="button"
            onClick={onRun}
            disabled={!canRun || loading}
            className="surface-specular inline-flex items-center gap-2 rounded-lg border border-leak/60 bg-[linear-gradient(180deg,rgba(244,63,94,0.26),rgba(244,63,94,0.12))] px-3.5 py-2 text-[13px] font-semibold text-rose-50 transition-colors hover:border-leak/85 hover:bg-leak/30 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? <Spinner /> : <FlaskConical aria-hidden="true" className="size-4" />}
            {loading ? "Running sandbox…" : "Run Live Canary Exploit (Sandcovery)"}
          </button>
        }
      />

      {!sandcoveryConfigured && !receipt && (
        <p className="text-[12.5px] text-amber-300/90">
          <span translate="no" className="font-mono text-[11.5px]">SANDCOVERY_API_KEY</span> is not configured on this
          deployment, so runs will be labeled deterministic fallback.
        </p>
      )}

      {error && (
        <p role="alert" className="rounded-lg border border-leak/40 bg-leak/10 px-3 py-2 text-[12.5px] text-rose-200">
          {error}
        </p>
      )}

      {!receipt && !error && (
        <ol
          aria-busy={loading}
          className={`grid gap-px overflow-hidden rounded-[10px] border border-line bg-line sm:grid-cols-3 ${loading ? "animate-pulse" : ""}`}
        >
          {BLUEPRINT.map((step, index) => (
            <li key={step.title} className="flex gap-3 bg-rail px-3.5 py-3">
              <span
                aria-hidden="true"
                className={`mt-px flex size-5 shrink-0 items-center justify-center rounded-full border font-[family-name:var(--font-display)] text-[12px] font-semibold ${step.tone}`}
              >
                {index + 1}
              </span>
              <span className="min-w-0">
                <span className="block text-[13px] font-semibold text-ink">{step.title}</span>
                <span className="mt-0.5 block text-[12px] leading-snug text-ink-muted">{step.body}</span>
              </span>
            </li>
          ))}
        </ol>
      )}

      {!receipt && !loading && <LastVerifiedRun />}

      {receipt && (
        <div className={`flex flex-col gap-3 transition-opacity ${loading ? "opacity-50" : ""}`}>
          {receipt.targetPathTitle && (
            <p className="text-[12.5px] text-ink-muted">
              Target chain:{" "}
              <span translate="no" className="font-mono text-[11.5px] text-ink">
                {receipt.targetPathTitle}
              </span>
            </p>
          )}
          {!live && <LastVerifiedRun />}
          <div className="grid gap-3 md:grid-cols-2">
            <Terminal title="BEFORE POLICY" outcome={receipt.before} canary={receipt.canaryToken} variant="before" />
            <Terminal title="AFTER MIN-CUT GATE" outcome={receipt.after} canary={receipt.canaryToken} variant="after" />
          </div>

          <div className="surface-well p-3">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <p className="min-w-0 text-[13px] font-medium text-ink">
                Sandbox Teardown Proof{" "}
                <span translate="no" className="font-mono text-[11px] font-normal break-all text-ink-faint">
                  {receipt.receiptId}
                </span>
              </p>
              <Pill tone={live ? "safe" : "gate"}>{live ? "● sandcovery_live" : "deterministic_fallback"}</Pill>
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-2.5 sm:grid-cols-4">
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
              <ProofField label="simulatedAt" value={TIME_FORMAT.format(new Date(receipt.simulatedAt))} />
            </div>
            {proof?.fallbackReason && (
              <p className="mt-2 text-[12px] text-amber-300/90">
                Fallback reason: <span className="font-mono text-[11.5px]">{proof.fallbackReason}</span>
              </p>
            )}
            {proof?.rateLimited && (
              <p className="mt-1 text-[12px] text-amber-300/90">
                Live sandbox rate limit (<span className="font-mono text-[11.5px]">{proof.rateLimited.reason}</span>), retry in{" "}
                {proof.rateLimited.retryAfterSeconds}s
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