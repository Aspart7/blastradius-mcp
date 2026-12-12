import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildSandboxCommand, simulateBlastRadiusCanary } from "@/lib/adapters/sandcovery";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { getPresetById } from "@/lib/presets/stacks";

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

  it("generates an executable Node.js sandbox harness that writes, leaks before, and blocks after", () => {
    const cmd = buildSandboxCommand({
      canary: "CANARY_BLAST_AABBCC112233",
      sourceId: "fetch",
      privateId: "filesystem",
      sinkId: "slack",
      sourceName: "fetch",
      privateName: "filesystem",
      sinkName: "slack",
      gatedServerIds: ["slack"],
    });

    const nodeMatch = cmd.match(/node -e "eval\(Buffer\.from\('([^']+)','base64'\)\.toString\('utf8'\)\)" '([^']+)'/);
    expect(nodeMatch).not.toBeNull();
    const scriptB64 = nodeMatch![1]!;
    const payloadB64 = nodeMatch![2]!;

    const stdout = execFileSync(
      process.execPath,
      ["-e", Buffer.from(scriptB64, "base64").toString("utf8"), payloadB64],
      { encoding: "utf8" }
    ).trim();

    const parsed = JSON.parse(stdout) as {
      runtime: string;
      beforeLeaked: boolean;
      afterLeaked: boolean;
      blockedByCheckpoint: string | null;
    };

    expect(parsed).toEqual({
      runtime: "node",
      beforeLeaked: true,
      afterLeaked: false,
      blockedByCheckpoint: "slack",
    });
  });
});
