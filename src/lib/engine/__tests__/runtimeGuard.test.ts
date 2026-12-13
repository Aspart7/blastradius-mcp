import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { analyzeMcpStack } from "@/lib/engine/graph";
import {
  buildRuntimeGuardPolicy,
  replayGuardScenarios,
  runtimeGuardHooksSettings,
} from "@/lib/engine/runtimeGuard";
import { getPresetById } from "@/lib/presets/stacks";
import {
  decide,
  emptyState,
  eventsForCompletedCall,
  parseState,
  rolesForCall,
  untrustedNotice,
} from "../../../../plugins/blastradius/hooks/guard-core.mjs";

const devCopilot = analyzeMcpStack(getPresetById("dev-copilot-trifecta")!.config);
const policy = buildRuntimeGuardPolicy(devCopilot);

function after(calls: string[]) {
  return { events: calls.flatMap((call) => eventsForCompletedCall(policy, call, "t")) };
}

describe("runtime flow guard policy", () => {
  it("maps every analyzed server and its known tools to taint roles", () => {
    expect(Object.keys(policy.servers).sort()).toEqual(["fetch", "filesystem", "github", "slack"]);
    expect(policy.servers.slack!.tools).toEqual({ slack_list_channels: [], slack_post_message: ["exfiltration_sink"] });
    expect(policy.servers.github!.tools.read_file).toEqual(["private_data"]);
    expect(policy.source.staticAskRules).toContain("mcp__slack__slack_post_message");
  });

  it("resolves roles for known tools, tool names, unknown servers, built-ins and BlastRadius itself", () => {
    expect(rolesForCall(policy, "mcp__fetch__fetch_url").roles).toEqual(["untrusted_input"]);
    expect(rolesForCall(policy, "mcp__slack__slack_list_channels").roles).toEqual([]);
    // Undeclared tool, classified by its own name.
    expect(rolesForCall(policy, "mcp__github__get_file_contents")).toEqual({ roles: ["private_data"], basis: "tool name" });
    // Undeclared tool the name rules cannot place: every role of its server.
    expect(rolesForCall(policy, "mcp__slack__do_something").roles).toEqual(["untrusted_input", "exfiltration_sink"]);
    expect(rolesForCall(policy, "mcp__mystery__anything").roles).toEqual(["untrusted_input", "exfiltration_sink"]);
    expect(rolesForCall(policy, "WebFetch").roles).toEqual(["untrusted_input"]);
    expect(rolesForCall(policy, "Read").roles).toEqual([]);
    expect(rolesForCall(policy, "mcp__plugin_blastradius_blastradius__analyze_mcp_stack").roles).toEqual([]);
  });

  it("asks on the outbound call only once the session holds untrusted input and private data", () => {
    const post = "mcp__slack__slack_post_message";
    expect(decide(policy, emptyState(), post).decision).toBe("none");
    expect(decide(policy, after(["mcp__fetch__fetch_url"]), post).decision).toBe("none");
    expect(decide(policy, after(["mcp__github__read_file"]), post).decision).toBe("none");

    // Order does not matter: private data read first, injection later, is still a live trifecta.
    const verdict = decide(policy, after(["mcp__filesystem__read_file", "WebFetch"]), post);
    expect(verdict.decision).toBe("ask");
    expect(verdict.reason).toContain("slack · slack_post_message");
    expect(verdict.reason).toContain("WebFetch");
    expect(verdict.reason).toContain("filesystem · read_file");

    // Read-only calls never ask, whatever the session holds.
    const tainted = after(["mcp__fetch__fetch_url", "mcp__github__read_file"]);
    expect(decide(policy, tainted, "mcp__slack__slack_list_channels").decision).toBe("none");
    expect(decide({ ...policy, mode: "deny" }, tainted, post).decision).toBe("deny");
  });

  it("tells Claude once, on the first untrusted output, that it is data", () => {
    const first = eventsForCompletedCall(policy, "mcp__fetch__fetch_url", "t");
    expect(untrustedNotice(emptyState(), first)).toContain("fetch · fetch_url");
    expect(untrustedNotice({ events: first }, eventsForCompletedCall(policy, "WebSearch", "t"))).toBeNull();
    expect(untrustedNotice(emptyState(), eventsForCompletedCall(policy, "mcp__github__read_file", "t"))).toBeNull();
  });

  it("skips torn or foreign lines in the session log", () => {
    const state = parseState(
      '{"role":"untrusted_input","toolName":"WebFetch","at":"t"}\n{"role":"priv\n{"role":"exfiltration_sink","toolName":"x"}\n'
    );
    expect(state.events).toHaveLength(1);
  });
});

describe("guard replay KPI", () => {
  it("catches the injected chain and stays quiet on the two harmless sessions", () => {
    const replay = replayGuardScenarios(devCopilot)!;
    const byId = Object.fromEntries(replay.scenarios.map((s) => [s.id, s]));
    expect(byId.attack!.calls).toEqual([
      "mcp__fetch__fetch_url",
      "mcp__github__read_file",
      "mcp__slack__slack_post_message",
    ]);
    expect(byId.attack!.promptedCalls).toEqual(["mcp__slack__slack_post_message"]);
    expect(byId.no_untrusted!.flowPrompts).toBe(0);
    expect(byId.no_private!.flowPrompts).toBe(0);
    expect(replay.totals).toEqual({ staticPrompts: 3, flowPrompts: 1, attacksCaught: 1, attacks: 1 });
  });

  it("has nothing to replay on a stack without lethal paths", () => {
    expect(replayGuardScenarios(analyzeMcpStack(getPresetById("read-only-research")!.config))).toBeNull();
  });

  it("wires PreToolUse fail-closed and PostToolUse taint recording", () => {
    const settings = runtimeGuardHooksSettings() as {
      hooks: Record<string, { matcher: string; hooks: { onFailure?: string }[] }[]>;
    };
    expect(settings.hooks.PreToolUse![0]!.matcher).toBe("mcp__.*|WebFetch|WebSearch");
    expect(settings.hooks.PreToolUse![0]!.hooks[0]!.onFailure).toBe("block");
    expect(settings.hooks.PostToolUse![0]!.hooks[0]!.onFailure).toBeUndefined();
  });
});

describe("blastradius-guard.mjs hook (end to end)", () => {
  const script = path.resolve(__dirname, "../../../../plugins/blastradius/hooks/blastradius-guard.mjs");
  const work = mkdtempSync(path.join(tmpdir(), "br-guard-"));
  const policyFile = path.join(work, "blastradius-guard.json");
  writeFileSync(policyFile, JSON.stringify(policy));
  afterAll(() => rmSync(work, { recursive: true, force: true }));

  function hook(input: unknown, policyPath = policyFile) {
    const result = spawnSync(process.execPath, [script], {
      input: typeof input === "string" ? input : JSON.stringify(input),
      encoding: "utf8",
      env: { ...process.env, BLASTRADIUS_GUARD_POLICY: policyPath, BLASTRADIUS_GUARD_STATE_DIR: path.join(work, "state") },
    });
    return { status: result.status, stdout: result.stdout, stderr: result.stderr };
  }
  const event = (hook_event_name: string, tool_name: string, session_id = "s-1") => ({
    hook_event_name,
    tool_name,
    session_id,
    cwd: work,
  });

  it("asks only after the session has taken in untrusted input and private data", () => {
    const post = "mcp__slack__slack_post_message";
    expect(hook(event("PreToolUse", post)).stdout).toBe("");

    const notice = JSON.parse(hook(event("PostToolUse", "mcp__fetch__fetch_url")).stdout);
    expect(notice.hookSpecificOutput.additionalContext).toContain("untrusted input");
    expect(hook(event("PreToolUse", post)).stdout).toBe("");

    expect(hook(event("PostToolUse", "mcp__github__read_file")).stdout).toBe("");
    const ask = JSON.parse(hook(event("PreToolUse", post)).stdout);
    expect(ask.hookSpecificOutput).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "ask" });
    expect(ask.hookSpecificOutput.permissionDecisionReason).toContain("github · read_file");

    // Another session starts clean.
    expect(hook(event("PreToolUse", post, "s-2")).stdout).toBe("");
  });

  it("stays silent when the project has no guard policy", () => {
    const result = hook(event("PreToolUse", "mcp__slack__slack_post_message"), path.join(work, "missing.json"));
    expect(result).toMatchObject({ status: 0, stdout: "" });
  });

  it("fails closed: a broken policy asks instead of letting the call through", () => {
    const broken = path.join(work, "broken.json");
    writeFileSync(broken, "{not json");
    const out = JSON.parse(hook(event("PreToolUse", "mcp__slack__slack_post_message"), broken).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(hook("not json").status).toBe(2);
  });
});
