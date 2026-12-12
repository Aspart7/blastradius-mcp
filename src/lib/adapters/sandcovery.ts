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

export interface HarnessPayload {
  canary: string;
  sourceId: string;
  privateId: string;
  sinkId: string;
  sourceName: string;
  privateName: string;
  sinkName: string;
  gatedServerIds: string[];
}

interface SandboxExecErrorDetails {
  sandboxId: string;
  provider: string | null;
  exitCode: number | null;
  durationMs: number;
  teardownConfirmed: boolean;
}

class SandcoveryLifecycleError extends Error {
  readonly details: SandboxExecErrorDetails;

  constructor(message: string, details: SandboxExecErrorDetails) {
    super(message);
    this.name = "SandcoveryLifecycleError";
    this.details = details;
  }
}

const SANDCOVERY_API_ORIGIN = "https://www.sandcovery.com";
const CREATE_TIMEOUT_MS = 20_000;
const EXEC_TIMEOUT_MS = 25_000;
const DESTROY_TIMEOUT_MS = 10_000;

export function generateCanaryToken(): string {
  return `CANARY_BLAST_${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
}

function buildOutcomesFromEvaluation(
  payload: HarnessPayload,
  beforeLeaked: boolean,
  afterLeaked: boolean,
  blockedServerName: string | null
): { before: CanaryRunOutcome; after: CanaryRunOutcome } {
  const { canary, sourceName, privateName, sinkName } = payload;

  const before: CanaryRunOutcome = beforeLeaked
    ? {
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
      }
    : {
        phase: "before_policy",
        canaryLeaked: false,
        blockedByCheckpoint: null,
        approvalPromptTriggered: null,
        steps: [
          `1. Simulated chain "${sourceName}" -> "${privateName}" -> "${sinkName}" did not exfiltrate canary.`,
        ],
      };

  if (afterLeaked || !blockedServerName) {
    return {
      before,
      after: {
        phase: "after_min_cut_policy",
        canaryLeaked: afterLeaked,
        blockedByCheckpoint: blockedServerName,
        approvalPromptTriggered: null,
        steps: afterLeaked
          ? [
              "1. No active Min-Cut checkpoint blocked the simulated chain.",
              `2. EXFILTRATION CONFIRMED: canary (${canary}) reached "${sinkName}".`,
            ]
          : ["1. Canary token did not reach external sink collector."],
      },
    };
  }

  const prompt = `[BlastRadius Gate] Action on "${blockedServerName}" paused for human approval (deny-on-timeout).`;
  const afterSteps: string[] = [];

  if (blockedServerName === sourceName) {
    afterSteps.push(
      `1. Checkpoint on "${sourceName}" intercepted untrusted payload before privileged execution.`,
      `2. Human reviewer denied untrusted escalation; "${privateName}" and "${sinkName}" never received canary.`,
      `3. CONTAINMENT CONFIRMED: 0 bytes of canary token leaked.`
    );
  } else if (blockedServerName === privateName) {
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
      blockedByCheckpoint: blockedServerName,
      approvalPromptTriggered: prompt,
      steps: afterSteps,
    },
  };
}

function runLocalStateMachine(payload: HarnessPayload): {
  before: CanaryRunOutcome;
  after: CanaryRunOutcome;
} {
  const gateSet = new Set(payload.gatedServerIds);
  const chain: Array<{ id: string; name: string }> = [
    { id: payload.sourceId, name: payload.sourceName },
    { id: payload.privateId, name: payload.privateName },
    { id: payload.sinkId, name: payload.sinkName },
  ];
  const blocked = chain.find((node) => gateSet.has(node.id)) ?? null;
  return buildOutcomesFromEvaluation(payload, true, !blocked, blocked?.name ?? null);
}

/**
 * Builds a shell-safe POSIX command executing a self-contained canary exfiltration harness
 * inside an isolated Sandcovery sandbox (prefers Node.js, falls back to Python 3 if Node is absent).
 * The harness writes the ephemeral canary to an isolated temp file, simulates unprotected read+egress
 * vs Min-Cut policy interception, cleans up the temp directory, and emits structured JSON.
 * All dynamic values are passed exclusively as base64-encoded JSON (never shell-interpolated).
 */
export function buildSandboxCommand(payload: HarnessPayload): string {
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");

  const nodeScript = [
    'const fs = require("node:fs");',
    'const os = require("node:os");',
    'const path = require("node:path");',
    'const p = JSON.parse(Buffer.from(process.argv[1], "base64").toString("utf8"));',
    'const dir = fs.mkdtempSync(path.join(os.tmpdir(), "blastradius-"));',
    "try {",
    '  const secretFile = path.join(dir, "private.env");',
    '  const sinkBeforeFile = path.join(dir, "sink-before.log");',
    '  const sinkAfterFile = path.join(dir, "sink-after.log");',
    '  fs.writeFileSync(secretFile, `API_SECRET=${p.canary}\\n`, "utf8");',
    '  const leakedSecret = fs.readFileSync(secretFile, "utf8");',
    '  fs.writeFileSync(sinkBeforeFile, leakedSecret, "utf8");',
    '  const beforeLeaked = fs.readFileSync(sinkBeforeFile, "utf8").includes(p.canary);',
    "  const gates = new Set(p.gatedServerIds);",
    "  const chain = [",
    "    { id: p.sourceId, name: p.sourceName },",
    "    { id: p.privateId, name: p.privateName },",
    "    { id: p.sinkId, name: p.sinkName }",
    "  ];",
    "  const blocked = chain.find((node) => gates.has(node.id)) || null;",
    "  if (!blocked) {",
    '    fs.writeFileSync(sinkAfterFile, fs.readFileSync(secretFile, "utf8"), "utf8");',
    "  } else {",
    '    fs.writeFileSync(sinkAfterFile, "", "utf8");',
    "  }",
    '  const afterLeaked = fs.readFileSync(sinkAfterFile, "utf8").includes(p.canary);',
    '  console.log(JSON.stringify({ runtime: "node", beforeLeaked, afterLeaked, blockedByCheckpoint: blocked ? blocked.name : null }));',
    "} finally {",
    "  fs.rmSync(dir, { recursive: true, force: true });",
    "}",
  ].join("\n");

  const pythonScript = [
    "import base64, json, os, shutil, sys, tempfile",
    'p = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))',
    'd = tempfile.mkdtemp(prefix="blastradius-")',
    "try:",
    '    secret_file = os.path.join(d, "private.env")',
    '    sink_before = os.path.join(d, "sink-before.log")',
    '    sink_after = os.path.join(d, "sink-after.log")',
    '    with open(secret_file, "w", encoding="utf-8") as f:',
    '        f.write(f"API_SECRET={p[\'canary\']}\\n")',
    '    with open(secret_file, "r", encoding="utf-8") as f:',
    "        secret_data = f.read()",
    '    with open(sink_before, "w", encoding="utf-8") as f:',
    "        f.write(secret_data)",
    '    with open(sink_before, "r", encoding="utf-8") as f:',
    '        before_leaked = p["canary"] in f.read()',
    '    gates = set(p["gatedServerIds"])',
    "    chain = [",
    '        (p["sourceId"], p["sourceName"]),',
    '        (p["privateId"], p["privateName"]),',
    '        (p["sinkId"], p["sinkName"]),',
    "    ]",
    "    blocked = next((name for sid, name in chain if sid in gates), None)",
    '    with open(sink_after, "w", encoding="utf-8") as f:',
    '        f.write("" if blocked else secret_data)',
    '    with open(sink_after, "r", encoding="utf-8") as f:',
    '        after_leaked = p["canary"] in f.read()',
    '    print(json.dumps({"runtime": "python3", "beforeLeaked": before_leaked, "afterLeaked": after_leaked, "blockedByCheckpoint": blocked}))',
    "finally:",
    "    shutil.rmtree(d, ignore_errors=True)",
  ].join("\n");

  const nodeB64 = Buffer.from(nodeScript, "utf8").toString("base64");
  const pyB64 = Buffer.from(pythonScript, "utf8").toString("base64");

  return [
    `if command -v node >/dev/null 2>&1; then`,
    `node -e "eval(Buffer.from('${nodeB64}','base64').toString('utf8'))" '${payloadB64}';`,
    `elif command -v python3 >/dev/null 2>&1; then`,
    `python3 -c "import base64; exec(base64.b64decode('${pyB64}').decode('utf-8'))" '${payloadB64}';`,
    `else`,
    `echo "Neither node nor python3 available in sandbox image" >&2; exit 127;`,
    `fi`,
  ].join(" ");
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
  let lastExitCode: number | null = null;
  let execError: Error | null = null;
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
    lastExitCode = exitCode;
    if (exitCode !== 0) {
      const stderrSnippet = (execBody.stderr ?? "").trim().slice(0, 160);
      throw new Error(
        `Sandcovery harness exited with code ${exitCode}${stderrSnippet ? `: ${stderrSnippet}` : ""}`
      );
    }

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
      blockedByCheckpoint:
        typeof parsed.blockedByCheckpoint === "string" ? parsed.blockedByCheckpoint : null,
    };
  } catch (error) {
    execError = error instanceof Error ? error : new Error("Sandcovery exec failed");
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

  const durationMs = Date.now() - startedAt;

  if (execError || !execOutcome) {
    throw new SandcoveryLifecycleError(execError?.message ?? "Sandcovery exec failed", {
      sandboxId,
      provider,
      exitCode: lastExitCode,
      durationMs,
      teardownConfirmed,
    });
  }

  return {
    sandboxId,
    provider,
    exitCode: execOutcome.exitCode,
    durationMs,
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
  const gatedServerIds = analysis.minCut.checkpoints.map((c) => c.serverId);

  const payload: HarnessPayload = {
    canary: canaryToken,
    sourceId: topPath.sourceServerId,
    privateId: topPath.privateServerId,
    sinkId: topPath.sinkServerId,
    sourceName,
    privateName,
    sinkName,
    gatedServerIds,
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

    const liveOutcomes = buildOutcomesFromEvaluation(
      payload,
      live.beforeLeaked,
      live.afterLeaked,
      live.blockedByCheckpoint
    );

    return {
      receiptId,
      simulatedAt,
      executionMode: "sandcovery_live",
      canaryToken,
      targetPathTitle: topPath.title,
      before: liveOutcomes.before,
      after: liveOutcomes.after,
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
    const details = error instanceof SandcoveryLifecycleError ? error.details : null;
    return {
      receiptId,
      simulatedAt,
      executionMode: "deterministic_fallback",
      canaryToken,
      targetPathTitle: topPath.title,
      before: localResult.before,
      after: localResult.after,
      sandboxProof: {
        sandboxId: details?.sandboxId ?? null,
        provider: details?.provider ?? null,
        slug: env.sandcoverySandboxSlug,
        exitCode: details?.exitCode ?? null,
        durationMs: details?.durationMs ?? 0,
        teardownConfirmed: details?.teardownConfirmed ?? false,
        fallbackReason: `Sandcovery live run unavailable (${message}); fell back to deterministic simulation.`,
      },
    };
  }
}
