import { afterEach, describe, expect, it, vi } from "vitest";
import { simulateBlastRadiusCanary } from "@/lib/adapters/sandcovery";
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
});
