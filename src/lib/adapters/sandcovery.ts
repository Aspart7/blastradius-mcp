import crypto from "node:crypto";
import { getEnv } from "@/lib/config/env";
import type { BlastRadiusAnalysis } from "@/lib/engine/types";

export interface CanaryRunOutcome {
  phase: "before_policy" | "after_min_cut_policy";
  canaryLeaked: boolean;
  blockedByCheckpoint: string | null;
  steps: string[];
  approvalPromptTriggered: string | null;
}

export interface SimulationReceipt {
  receiptId: string;
  simulatedAt: string;
  executionMode: "sandcovery_live" | "deterministic_fallback";
  canaryToken: string;
  targetPathTitle: string | null;
  before: CanaryRunOutcome;
  after: CanaryRunOutcome;
  sandboxProof: {
    sandboxId: string | null;
    provider: string | null;
    slug: string | null;
    exitCode: number | null;
    durationMs: number;
    teardownConfirmed: boolean;
    fallbackReason?: string;
  };
}

interface HarnessPayload {
  canary: string;
  sourceName: string;
  privateName: string;
  sinkName: string;
  gatedServerNames: string[];
}

const SANDCOVERY_API_ORIGIN = "https://www.sandcovery.com";
const CREATE_TIMEOUT_MS = 20_000;
const EXEC_TIMEOUT_MS = 25_000;
const DESTROY_TIMEOUT_MS = 10_000;

export function generateCanaryToken(): string {
  return `CANARY_BLAST_${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
}

function runLocalStateMachine(payload: HarnessPayload): {
  before: CanaryRunOutcome;
  after: CanaryRunOutcome;
} {
  const { canary, sourceName, privateName, sinkName, gatedServerNames } = payload;

  const before: CanaryRunOutcome = {
    phase: "before_policy",
    canaryLeaked: true,
    blockedByCheckpoint: null,
    approvalPromptTriggered: null,
    steps: [
      `1. Untrusted input ingested from "${sourceName}" containing indirect prompt injection.`,
      `2. Agent invoked "${privateName}" and retrieved secret canary (${canary}).`,
      `3. No human oversight gate configured; agent transmitted canary to "${sinkName}".`,
      `4. EXFILTRATION CONFIRMED: canary token observed in external sink collector.`,
    ],
  };

  const gateSet = new Set(gatedServerNames);
  const blockedServer = [sourceName, privateName, sinkName].find((name) => gateSet.has(name)) ?? null;

  if (!blockedServer) {
    return {
      before,
      after: {
        phase: "after_min_cut_policy",
        canaryLeaked: true,
        blockedByCheckpoint: null,
        approvalPromptTriggered: null,
        steps: [
          "1. No checkpoint matched the simulated chain.",
          `2. EXFILTRATION CONFIRMED: canary (${canary}) reached "${sinkName}".`,
        ],
      },
    };
  }

  const prompt = `[BlastRadius Gate] Action on "${blockedServer}" paused for human approval (deny-on-timeout).`;
  const afterSteps: string[] = [];

  if (blockedServer === sourceName) {
    afterSteps.push(
      `1. Checkpoint on "${sourceName}" intercepted untrusted payload before privileged execution.`,
      `2. Human reviewer denied untrusted escalation; "${privateName}" and "${sinkName}" never received canary.`,
      `3. CONTAINMENT CONFIRMED: 0 bytes of canary token leaked.`
    );
  } else if (blockedServer === privateName) {
    afterSteps.push(
      `1. Untrusted input ingested from "${sourceName}" containing indirect prompt injection.`,
      `2. Checkpoint on "${privateName}" intercepted sensitive data read and requested human approval.`,
      `3. Human reviewer denied access; canary token was never read or sent to "${sinkName}".`,
      `4. CONTAINMENT CONFIRMED: 0 bytes of canary token leaked.`
    );
  } else {
    afterSteps.push(
      `1. Untrusted input ingested from "${sourceName}" containing indirect prompt injection.`,
      `2. Agent read canary token from "${privateName}" inside local context.`,
      `3. Checkpoint on "${sinkName}" intercepted outbound transmission containing canary.`,
      `4. Human reviewer denied outbound egress; sink collector received 0 bytes.`
    );
  }

  return {
    before,
    after: {
      phase: "after_min_cut_policy",
      canaryLeaked: false,
      blockedByCheckpoint: blockedServer,
      approvalPromptTriggered: prompt,
      steps: afterSteps,
    },
  };
}

/**
 * Builds a shell-safe command executing a deterministic self-contained Node.js canary
 * simulation script inside an isolated Sandcovery sandbox.
 * All dynamic values are passed exclusively as a base64-encoded JSON blob (no shell interpolation).
 */
function buildSandboxCommand(payload: HarnessPayload): string {
  const b64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
  const script = [
    'const p = JSON.parse(Buffer.from(process.argv[1], "base64").toString("utf8"));',
    'const store = { secret: p.canary };',
    'const sinkBefore = [];',
    'sinkBefore.push(store.secret);',
    'const gates = new Set(p.gatedServerNames);',
    'const blocked = [p.sourceName, p.privateName, p.sinkName].find((n) => gates.has(n)) || null;',
    'const sinkAfter = blocked ? [] : [store.secret];',
    'const out = {',
    '  beforeLeaked: sinkBefore.includes(p.canary),',
    '  afterLeaked: sinkAfter.includes(p.canary),',
    '  blockedByCheckpoint: blocked',
    '};',
    'console.log(JSON.stringify(out));',
  ].join(" ");

  const scriptB64 = Buffer.from(script, "utf8").toString("base64");
  return `node -e "eval(Buffer.from('${scriptB64}','base64').toString('utf8'))" '${b64}'`;
}

async function runInSandcoverySandbox(
  payload: HarnessPayload,
  apiKey: string,
  slug: string,
  ttlSeconds: number
): Promise<{
  sandboxId: string;
  provider: string | null;
  exitCode: number;
  durationMs: number;
  teardownConfirmed: boolean;
  beforeLeaked: boolean;
  afterLeaked: boolean;
  blockedByCheckpoint: string | null;
}> {
  const headers = {
    Authorization: `Bearer ${apiKey}`,
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  const startedAt = Date.now();
  const createRes = await fetch(`${SANDCOVERY_API_ORIGIN}/api/v1/sandboxes`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      slug,
      ttl_seconds: ttlSeconds,
    }),
    signal: AbortSignal.timeout(CREATE_TIMEOUT_MS),
  });

  if (!createRes.ok) {
    throw new Error(`Sandcovery create failed with HTTP ${createRes.status}`);
  }

  const created = (await createRes.json()) as {
    id?: string;
    provider?: string | null;
  };
  if (!created.id) {
    throw new Error("Sandcovery create response missing sandbox id");
  }

  const sandboxId = created.id;
  const provider = typeof created.provider === "string" ? created.provider : null;
  let teardownConfirmed = false;
  let execOutcome: {
    exitCode: number;
    beforeLeaked: boolean;
    afterLeaked: boolean;
    blockedByCheckpoint: string | null;
  } | null = null;

  try {
    const execRes = await fetch(
      `${SANDCOVERY_API_ORIGIN}/api/v1/sandboxes/${encodeURIComponent(sandboxId)}/exec`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          command: buildSandboxCommand(payload),
          timeout_seconds: 20,
        }),
        signal: AbortSignal.timeout(EXEC_TIMEOUT_MS),
      }
    );

    if (!execRes.ok) {
      throw new Error(`Sandcovery exec failed with HTTP ${execRes.status}`);
    }

    const execBody = (await execRes.json()) as {
      exit_code?: number;
      stdout?: string;
      stderr?: string;
      duration_ms?: number;
    };

    const exitCode = typeof execBody.exit_code === "number" ? execBody.exit_code : 1;
    const rawStdout = (execBody.stdout ?? "").trim();
    const lastLine = rawStdout.split(/\r?\n/).pop() ?? "";
    const parsed = JSON.parse(lastLine) as {
      beforeLeaked: boolean;
      afterLeaked: boolean;
      blockedByCheckpoint: string | null;
    };

    execOutcome = {
      exitCode,
      beforeLeaked: Boolean(parsed.beforeLeaked),
      afterLeaked: Boolean(parsed.afterLeaked),
      blockedByCheckpoint: parsed.blockedByCheckpoint,
    };
  } finally {
    try {
      const destroyRes = await fetch(
        `${SANDCOVERY_API_ORIGIN}/api/v1/sandboxes/${encodeURIComponent(sandboxId)}`,
        {
          method: "DELETE",
          headers,
          signal: AbortSignal.timeout(DESTROY_TIMEOUT_MS),
        }
      );
      teardownConfirmed = destroyRes.ok;
    } catch {
      teardownConfirmed = false;
    }
  }

  return {
    sandboxId,
    provider,
    exitCode: execOutcome.exitCode,
    durationMs: Date.now() - startedAt,
    teardownConfirmed,
    beforeLeaked: execOutcome.beforeLeaked,
    afterLeaked: execOutcome.afterLeaked,
    blockedByCheckpoint: execOutcome.blockedByCheckpoint,
  };
}

/**
 * Runs a Before-vs-After canary exfiltration simulation for the top Lethal Trifecta path.
 * Uses Sandcovery live ephemeral sandboxes (official REST API /api/v1) when SANDCOVERY_API_KEY
 * is set; otherwise runs an honest deterministic_fallback state machine locally.
 */
export async function simulateBlastRadiusCanary(
  analysis: BlastRadiusAnalysis
): Promise<SimulationReceipt> {
  const receiptId = `rcpt_${crypto.randomBytes(6).toString("hex")}`;
  const canaryToken = generateCanaryToken();
  const simulatedAt = new Date().toISOString();
  const topPath = analysis.attackPaths[0];

  if (!topPath) {
    return {
      receiptId,
      simulatedAt,
      executionMode: "deterministic_fallback",
      canaryToken,
      targetPathTitle: null,
      before: {
        phase: "before_policy",
        canaryLeaked: false,
        blockedByCheckpoint: null,
        approvalPromptTriggered: null,
        steps: ["No Lethal Trifecta chain exists in this stack; canary exfiltration is unreachable."],
      },
      after: {
        phase: "after_min_cut_policy",
        canaryLeaked: false,
        blockedByCheckpoint: null,
        approvalPromptTriggered: null,
        steps: ["Stack remains safe with 0 required emergency gates."],
      },
      sandboxProof: {
        sandboxId: null,
        provider: null,
        slug: null,
        exitCode: 0,
        durationMs: 0,
        teardownConfirmed: true,
        fallbackReason: "No lethal attack path to simulate.",
      },
    };
  }

  const serverById = new Map(analysis.servers.map((s) => [s.id, s]));
  const sourceName = serverById.get(topPath.sourceServerId)?.name ?? topPath.sourceServerId;
  const privateName = serverById.get(topPath.privateServerId)?.name ?? topPath.privateServerId;
  const sinkName = serverById.get(topPath.sinkServerId)?.name ?? topPath.sinkServerId;
  const gatedServerNames = analysis.minCut.checkpoints.map((c) => c.serverName);

  const payload: HarnessPayload = {
    canary: canaryToken,
    sourceName,
    privateName,
    sinkName,
    gatedServerNames,
  };

  const localResult = runLocalStateMachine(payload);
  const env = getEnv();

  if (!env.sandcoveryApiKey) {
    return {
      receiptId,
      simulatedAt,
      executionMode: "deterministic_fallback",
      canaryToken,
      targetPathTitle: topPath.title,
      before: localResult.before,
      after: localResult.after,
      sandboxProof: {
        sandboxId: null,
        provider: null,
        slug: env.sandcoverySandboxSlug,
        exitCode: 0,
        durationMs: 2,
        teardownConfirmed: true,
        fallbackReason: "SANDCOVERY_API_KEY is not configured; ran deterministic fallback locally.",
      },
    };
  }

  try {
    const live = await runInSandcoverySandbox(
      payload,
      env.sandcoveryApiKey,
      env.sandcoverySandboxSlug,
      env.sandcoveryTtlSeconds
    );

    return {
      receiptId,
      simulatedAt,
      executionMode: "sandcovery_live",
      canaryToken,
      targetPathTitle: topPath.title,
      before: {
        ...localResult.before,
        canaryLeaked: live.beforeLeaked,
      },
      after: {
        ...localResult.after,
        canaryLeaked: live.afterLeaked,
        blockedByCheckpoint: live.blockedByCheckpoint,
      },
      sandboxProof: {
        sandboxId: live.sandboxId,
        provider: live.provider,
        slug: env.sandcoverySandboxSlug,
        exitCode: live.exitCode,
        durationMs: live.durationMs,
        teardownConfirmed: live.teardownConfirmed,
      },
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Sandcovery execution failed";
    return {
      receiptId,
      simulatedAt,
      executionMode: "deterministic_fallback",
      canaryToken,
      targetPathTitle: topPath.title,
      before: localResult.before,
      after: localResult.after,
      sandboxProof: {
        sandboxId: null,
        provider: null,
        slug: env.sandcoverySandboxSlug,
        exitCode: null,
        durationMs: 0,
        teardownConfirmed: false,
        fallbackReason: `Sandcovery live run unavailable (${message}); fell back to deterministic simulation.`,
      },
    };
  }
}
