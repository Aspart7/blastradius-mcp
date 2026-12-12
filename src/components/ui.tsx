"use client";

import { Check, Copy, Download } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { RiskGrade, TaintRole } from "@/components/types";

export type Tone = "leak" | "gate" | "safe" | "probe" | "neutral";

const TONE_CLASSES: Record<Tone, string> = {
  leak: "border-leak/40 bg-leak/10 text-rose-300",
  gate: "border-gate/40 bg-gate/10 text-amber-300",
  safe: "border-safe/40 bg-safe/10 text-emerald-300",
  probe: "border-probe/40 bg-probe/10 text-sky-300",
  neutral: "border-line-strong bg-panel-raised text-ink-muted",
};

export function Pill({
  tone = "neutral",
  children,
  className = "",
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-medium tracking-wide uppercase ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export const ROLE_META: Record<TaintRole, { label: string; short: string; tone: Tone }> = {
  untrusted_input: { label: "Untrusted Input", short: "UNTRUSTED", tone: "probe" },
  private_data: { label: "Private Data", short: "PRIVATE", tone: "gate" },
  exfiltration_sink: { label: "Exfiltration Sink", short: "SINK", tone: "leak" },
};

export function gradeTone(grade: RiskGrade): Tone {
  if (grade === "CRITICAL" || grade === "HIGH") return "leak";
  if (grade === "MODERATE") return "gate";
  return "safe";
}

export function gradeTextClass(grade: RiskGrade): string {
  const tone = gradeTone(grade);
  return tone === "leak" ? "text-rose-400" : tone === "gate" ? "text-amber-300" : "text-emerald-400";
}

export function Spinner({ className = "" }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={`inline-block size-3.5 animate-spin rounded-full border-2 border-current border-r-transparent ${className}`}
    />
  );
}

async function writeClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  }
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  return (
    <button
      type="button"
      onClick={async () => {
        if (await writeClipboard(text)) {
          setCopied(true);
          if (timer.current) clearTimeout(timer.current);
          timer.current = setTimeout(() => setCopied(false), 1600);
        }
      }}
      className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-panel-raised px-2.5 py-1 font-mono text-[11px] text-ink transition hover:border-ink-faint"
    >
      {copied ? <Check className="size-3.5 text-emerald-400" /> : <Copy className="size-3.5" />}
      {copied ? "Copied" : label}
    </button>
  );
}

export function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function DownloadButton({ filename, data }: { filename: string; data: unknown }) {
  return (
    <button
      type="button"
      onClick={() => downloadJson(filename, data)}
      className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-panel-raised px-2.5 py-1 font-mono text-[11px] text-ink transition hover:border-ink-faint"
    >
      <Download className="size-3.5" />
      .json
    </button>
  );
}

export function SectionTitle({
  index,
  title,
  aside,
}: {
  index: string;
  title: string;
  aside?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="flex items-baseline gap-2 text-[13px] font-semibold tracking-wide text-ink">
        <span className="font-mono text-[10.5px] text-ink-faint">{index}</span>
        {title}
      </h2>
      {aside}
    </div>
  );
}
