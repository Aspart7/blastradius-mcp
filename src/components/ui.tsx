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
  neutral: "border-line-strong bg-white/[0.03] text-ink-muted",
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
      className={`inline-flex items-center gap-1 rounded-[5px] border px-1.5 py-px font-mono text-[10.5px] leading-[16px] font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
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
      aria-hidden="true"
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
      className="surface-specular inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-panel-raised px-2.5 py-1 text-[11.5px] font-medium text-ink transition-colors hover:border-white/25 hover:bg-[#18213a]"
    >
      {copied ? <Check aria-hidden="true" className="size-3.5 text-emerald-400" /> : <Copy aria-hidden="true" className="size-3.5" />}
      <span aria-live="polite">{copied ? "Copied" : label}</span>
    </button>
  );
}

export function downloadJson(filename: string, data: unknown): void {
  downloadText(filename, JSON.stringify(data, null, 2), "application/json");
}

export function downloadText(filename: string, text: string, type = "text/plain"): void {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function DownloadButton({ filename, data, text }: { filename: string; data?: unknown; text?: string }) {
  const extension = filename.slice(filename.lastIndexOf("."));
  return (
    <button
      type="button"
      onClick={() =>
        text !== undefined ? downloadText(filename, text, "application/yaml") : downloadJson(filename, data)
      }
      className="surface-specular inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-panel-raised px-2.5 py-1 text-[11.5px] font-medium text-ink transition-colors hover:border-white/25 hover:bg-[#18213a]"
    >
      <Download aria-hidden="true" className="size-3.5" />
      <span className="font-mono">{extension}</span>
    </button>
  );
}

export function SectionTitle({
  title,
  description,
  aside,
  id,
}: {
  title: string;
  description?: ReactNode;
  aside?: ReactNode;
  id?: string;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
      <div className="min-w-0">
        <h2 id={id} className="text-[14px] leading-tight font-semibold text-ink">
          {title}
        </h2>
        {description && <p className="mt-0.5 text-[12.5px] leading-snug text-ink-muted">{description}</p>}
      </div>
      {aside}
    </div>
  );
}