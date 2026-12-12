import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildSandboxCommand,
  getHarnessScripts,
  parseHarnessReport,
  selectSimulationPath,
  simulateBlastRadiusCanary,
  type HarnessPayload,
  type HarnessReport,
} from "@/lib/adapters/sandcovery";
import { buildClaudeCodePermissions, enforcedGateForPath } from "@/lib/engine/claudeCode";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById } from "@/lib/presets/stacks";

const PYTHON3_AVAILABLE = (() => {
  try {
    execFileSync("python3", ["-c", "import sys; assert sys.version_info >= (3, 7)"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

describe("Sandcovery Canary Simulator Adapter", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("proves canary leaks before policy and is blocked after Min-Cut policy (deterministic fallback)", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "");
    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });

    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(receipt.executionMode).toBe("deterministic_fallback");
    expect(receipt.canaryToken).toMatch(/^CANARY_BLAST_[A-F0-9]{12}$/);
    expect(receipt.before.canaryLeaked).toBe(true);
    expect(receipt.after.canaryLeaked).toBe(false);
    expect(receipt.after.blockedByCheckpoint).toBeTruthy();
    expect(receipt.after.approvalPromptTriggered).toContain("[BlastRadius Gate]");
    expect(receipt.sandboxProof.fallbackReason).toContain("SANDCOVERY_API_KEY");
  });

  it("handles safe stacks with 0 lethal paths without false leaks", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "");
    const preset = getPresetById("read-only-research")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });

    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(receipt.targetPathTitle).toBeNull();
    expect(receipt.before.canaryLeaked).toBe(false);
    expect(receipt.after.canaryLeaked).toBe(false);
  });

  it("executes live Sandcovery REST lifecycle and reports accurate teardownConfirmed=false when DELETE fails", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: "sbx_test123", provider: "e2b" }), { status: 201 })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            exit_code: 0,
            stdout: JSON.stringify({
              beforeLeaked: true,
              afterLeaked: false,
              blockedByCheckpoint: "slack",
            }),
            stderr: "",
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(new Response("destroy failed", { status: 500 }));

    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(receipt.executionMode).toBe("sandcovery_live");
    expect(receipt.sandboxProof.sandboxId).toBe("sbx_test123");
    expect(receipt.sandboxProof.provider).toBe("e2b");
    expect(receipt.sandboxProof.teardownConfirmed).toBe(false);
    expect(receipt.before.canaryLeaked).toBe(true);
    expect(receipt.after.canaryLeaked).toBe(false);
  });

  it("falls back honestly to deterministic_fallback when live Sandcovery create returns 503", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("upstream unavailable", { status: 503 })
    );

    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(receipt.executionMode).toBe("deterministic_fallback");
    expect(receipt.sandboxProof.sandboxId).toBeNull();
    expect(receipt.sandboxProof.fallbackReason).toContain("HTTP 503");
  });

  it("preserves sandboxId and teardownConfirmed=true when exec fails after create succeeds", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: "sbx_exec_fail", provider: "daytona" }), { status: 201 })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            exit_code: 127,
            stdout: "",
            stderr: "runtime missing",
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ deleted: true }), { status: 200 }));

    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(receipt.executionMode).toBe("deterministic_fallback");
    expect(receipt.sandboxProof.sandboxId).toBe("sbx_exec_fail");
    expect(receipt.sandboxProof.provider).toBe("daytona");
    expect(receipt.sandboxProof.exitCode).toBe(127);
    expect(receipt.sandboxProof.teardownConfirmed).toBe(true);
    expect(receipt.sandboxProof.fallbackReason).toContain("exited with code 127");
  });

  it("produces consistent after.steps when live sandbox reports afterLeaked=true", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: "sbx_leaked", provider: "e2b" }), { status: 201 })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            exit_code: 0,
            stdout: JSON.stringify({
              beforeLeaked: true,
              afterLeaked: true,
              blockedByCheckpoint: null,
            }),
            stderr: "",
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ deleted: true }), { status: 200 }));

    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const receipt = await simulateBlastRadiusCanary(analysis);

    expect(receipt.executionMode).toBe("sandcovery_live");
    expect(receipt.after.canaryLeaked).toBe(true);
    expect(receipt.after.steps.join(" ")).toContain("EXFILTRATION CONFIRMED");
    expect(receipt.after.steps.join(" ")).not.toContain("CONTAINMENT CONFIRMED");
  });

  it("really exfiltrates over loopback HTTP before policy and sends 0 requests after the Min-Cut gate (Node harness)", () => {
    const canary = "CANARY_BLAST_AABBCC112233";
    const report = runNodeHarness({ ...BASE_PAYLOAD, canary, gatedServerIds: ["slack"] });

    expect(report.runtime).toBe("node");
    expect(report.collectorPort).toBeGreaterThan(0);
    expect(report.beforeLeaked).toBe(true);
    expect(report.beforeHttpRequests).toBe(1);
    // Body is exactly the planted secret line "API_SECRET=<canary>\n".
    expect(report.beforeBytesExfiltrated).toBe(Buffer.byteLength(`API_SECRET=${canary}\n`));
    expect(report.afterLeaked).toBe(false);
    expect(report.afterHttpRequests).toBe(0);
    expect(report.afterBytesExfiltrated).toBe(0);
    expect(report.blockedByCheckpoint).toBe("slack");
  });

  it("blocks at the first gated node of the chain and leaks when no gate covers the path", () => {
    const gatedSource = runNodeHarness({ ...BASE_PAYLOAD, gatedServerIds: ["fetch", "slack"] });
    expect(gatedSource.blockedByCheckpoint).toBe("fetch");
    expect(gatedSource.afterHttpRequests).toBe(0);

    const ungated = runNodeHarness({ ...BASE_PAYLOAD, gatedServerIds: ["unrelated"] });
    expect(ungated.blockedByCheckpoint).toBeNull();
    expect(ungated.afterLeaked).toBe(true);
    expect(ungated.afterHttpRequests).toBe(1);
    expect(ungated.afterBytesExfiltrated).toBeGreaterThan(0);
  });

  it.runIf(PYTHON3_AVAILABLE)("runs the identical HTTP harness on the python3 fallback runtime", () => {
    const { python } = getHarnessScripts();
    const payloadB64 = Buffer.from(JSON.stringify({ ...BASE_PAYLOAD, gatedServerIds: ["slack"] })).toString("base64");
    const report = parseHarnessReport(execFileSync("python3", ["-c", python, payloadB64], { encoding: "utf8" }));
    expect(report.runtime).toBe("python3");
    expect(report.beforeHttpRequests).toBe(1);
    expect(report.afterHttpRequests).toBe(0);
    expect(report.afterLeaked).toBe(false);
  });

  it("surfaces live network telemetry from the sandbox harness in sandboxProof", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: "sbx_net", provider: "e2b" }), { status: 201 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            exit_code: 0,
            stdout: JSON.stringify({
              runtime: "python3",
              collectorPort: 41234,
              beforeLeaked: true,
              afterLeaked: false,
              blockedByCheckpoint: "slack",
              beforeHttpRequests: 1,
              beforeBytesExfiltrated: 37,
              afterHttpRequests: 0,
              afterBytesExfiltrated: 0,
            }),
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ deleted: true }), { status: 200 }));

    const preset = getPresetById("dev-copilot-trifecta")!;
    const receipt = await simulateBlastRadiusCanary(analyzeMcpStack(preset.config, { stackId: preset.id }));

    expect(receipt.executionMode).toBe("sandcovery_live");
    expect(receipt.sandboxProof).toMatchObject({
      runtime: "python3",
      collectorPort: 41234,
      beforeHttpRequests: 1,
      beforeBytesExfiltrated: 37,
      afterHttpRequests: 0,
      afterBytesExfiltrated: 0,
    });
    expect(receipt.before.steps.join(" ")).toContain("127.0.0.1:41234");
  });

  it("degrades to an honest deterministic_fallback with retryAfterSeconds when the live-run guard refuses", async () => {
    vi.stubEnv("SANDCOVERY_API_KEY", "ak_test_dummy_key");
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const preset = getPresetById("dev-copilot-trifecta")!;
    const receipt = await simulateBlastRadiusCanary(analyzeMcpStack(preset.config), {
      liveRunGuard: () => ({
        allowed: false,
        reason: "cooldown",
        retryAfterSeconds: 12,
        message: "Live sandbox cooldown active; retry in 12s.",
      }),
    });

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(receipt.executionMode).toBe("deterministic_fallback");
    expect(receipt.sandboxProof.runtime).toBe("local_state_machine");
    expect(receipt.sandboxProof.beforeHttpRequests).toBeNull();
    expect(receipt.sandboxProof.rateLimited).toEqual({ reason: "cooldown", retryAfterSeconds: 12 });
    expect(receipt.sandboxProof.fallbackReason).toContain("retryAfterSeconds=12");
    expect(receipt.after.canaryLeaked).toBe(false);
  });
});

const BASE_PAYLOAD: HarnessPayload = {
  canary: "CANARY_BLAST_0011223344AA",
  sourceId: "fetch",
  privateId: "filesystem",
  sinkId: "slack",
  sourceName: "fetch",
  privateName: "filesystem",
  sinkName: "slack",
  gatedServerIds: [],
};

/** Extracts the exact Node one-liner from the shell command and runs it on this machine's Node. */
function runNodeHarness(payload: HarnessPayload): HarnessReport {
  const cmd = buildSandboxCommand(payload);
  const nodeMatch = cmd.match(/node -e "eval\(Buffer\.from\('([^']+)','base64'\)\.toString\('utf8'\)\)" '([^']+)'/);
  expect(nodeMatch).not.toBeNull();
  const stdout = execFileSync(
    process.execPath,
    ["-e", Buffer.from(nodeMatch![1]!, "base64").toString("utf8"), nodeMatch![2]!],
    { encoding: "utf8", timeout: 15_000 }
  );
  return parseHarnessReport(stdout);
}

describe("simulation chain selection", () => {
  it("replays a chain across three distinct servers when one exists (the compositional case)", () => {
    const analysis = analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config);
    // The engine ranks the single-server GitHub trifecta first; the demo should show composition.
    expect(analysis.attackPaths[0]?.kind).toBe("single_server_trifecta");
    const path = selectSimulationPath(analysis)!;
    expect(new Set([path.sourceServerId, path.privateServerId, path.sinkServerId]).size).toBe(3);
    const maxSeverity = Math.max(
      ...analysis.attackPaths
        .filter((p) => new Set([p.sourceServerId, p.privateServerId, p.sinkServerId]).size === 3)
        .map((p) => p.severityScore)
    );
    expect(path.severityScore).toBe(maxSeverity);
  });

  it("replays the gate the Claude Code export enforces, not the first Min-Cut server on the chain", async () => {
    // dev-copilot replays fetch -> github -> slack. Both github and slack are checkpoints, but the
    // exported ask rules leave github reads prompt-free and gate slack_post_message, so the replay
    // must let the read happen and stop the outbound POST at slack.
    const preset = getPresetById("dev-copilot-trifecta")!;
    const analysis = analyzeMcpStack(preset.config, { stackId: preset.id });
    const path = selectSimulationPath(analysis)!;
    expect([path.sourceServerId, path.privateServerId, path.sinkServerId]).toEqual(["fetch", "github", "slack"]);
    expect(enforcedGateForPath(analysis, path)).toEqual({ serverId: "slack", role: "exfiltration_sink" });
    expect(buildClaudeCodePermissions(analysis).settings.permissions.ask).toContain("mcp__slack__slack_post_message");

    const receipt = await simulateBlastRadiusCanary(analysis);
    expect(receipt.executionMode).toBe("deterministic_fallback");
    expect(receipt.after.blockedByCheckpoint).toBe("slack");
    expect(receipt.after.canaryLeaked).toBe(false);
    expect(receipt.after.steps.join(" ")).toContain("intercepted the outbound HTTP POST");
  });

  it("falls back to the top path when no three-server chain exists, and to undefined for safe stacks", () => {
    const single = analyzeMcpStack({
      mcpServers: { hub: { command: "npx", args: ["x"], tools: ["fetch_url", "read_file", "send_email"] } },
    });
    expect(selectSimulationPath(single)).toBe(single.attackPaths[0]);
    expect(selectSimulationPath(analyzeMcpStack(getPresetById("read-only-research")!.config))).toBeUndefined();
  });
});
