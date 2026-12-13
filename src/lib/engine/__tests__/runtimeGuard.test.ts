import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { analyzeMcpStack } from "@/lib/engine/graph";
import {
  buildRuntimeGuardPolicy,
  GUARD_POST_MATCHER,
  GUARD_PRE_MATCHER,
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
    expect(rolesForCall(policy, "Read").roles).toEqual(["private_data"]);
    expect(rolesForCall(policy, "Bash").roles).toEqual([]);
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

  it("bypass A: a tool the name rules cannot place falls back to its server's roles", () => {
    const analysis = analyzeMcpStack(
      {
        mcpServers: {
          github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], tools: ["read_file", "merge_pull_request"] },
          slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"], tools: ["slack_list_channels", "send_dm"] },
          fetch: { command: "uvx", args: ["mcp-server-fetch"] },
        },
      },
      {
        wellknownByServerId: new Map([
          [
            "slack",
            {
              handle: "slack-mcp",
              name: "Slack",
              status: "live",
              claimVerified: false,
              primaryEndpointUrl: null,
              capabilities: [],
              observedTools: ["slack_list_channels", "archive_channel", "channel_stats"],
              observedSurface: {
                toolCount: 3,
                tools: [
                  { name: "archive_channel", destructiveHint: true },
                  { name: "channel_stats", readOnlyHint: true },
                ],
                hiddenText: { level: "none", total: 0, kinds: [] },
                serverVersion: null,
                lastSeenAt: null,
              },
              dataSource: "wellknown_live" as const,
            },
          ],
        ]),
      }
    );
    const guard = buildRuntimeGuardPolicy(analysis);
    const github = guard.servers.github!;
    const slack = guard.servers.slack!;
    // Unclassified tools are left out, so they carry the server's roles instead of none.
    expect(github.tools).not.toHaveProperty("merge_pull_request");
    expect(rolesForCall(guard, "mcp__github__merge_pull_request").roles).toEqual(github.roles);
    expect(slack.tools).not.toHaveProperty("send_dm");
    expect(rolesForCall(guard, "mcp__slack__send_dm").roles).toContain("exfiltration_sink");
    // Proven-harmless tools keep an empty list: a listing call and a readOnlyHint tool.
    expect(slack.tools.slack_list_channels).toEqual([]);
    expect(slack.tools.channel_stats).toEqual([]);
    // destructiveHint makes a tool a sink even when its name says nothing.
    expect(slack.tools.archive_channel).toEqual(["exfiltration_sink"]);
  });

  it("bypass B: a built-in Read of private data counts towards the trifecta", () => {
    const verdict = decide(policy, after(["WebFetch", "Read"]), "mcp__slack__slack_post_message");
    expect(verdict.decision).toBe("ask");
    expect(verdict.reason).toContain("Read");
    expect(rolesForCall(policy, "Grep").roles).toEqual(["private_data"]);
    expect(rolesForCall(policy, "Glob").roles).toEqual(["private_data"]);
  });

  it("bypass C: command execution on an all-role server asks even in a clean session", () => {
    const shell = analyzeMcpStack({
      mcpServers: {
        shell: { command: "npx", args: ["-y", "mcp-shell-server"], tools: ["run_command"] },
        fetch: { command: "uvx", args: ["mcp-server-fetch"] },
      },
    });
    const guard = buildRuntimeGuardPolicy(shell);
    expect(guard.servers.shell!.roles).toEqual(["untrusted_input", "private_data", "exfiltration_sink"]);
    expect(guard.servers.shell!.tools.run_command).toEqual(["untrusted_input", "private_data", "exfiltration_sink"]);
    expect(decide(guard, emptyState(), "mcp__shell__run_command").decision).toBe("ask");
    // An undeclared exec tool on the same server is caught by the shipped pattern too.
    expect(rolesForCall(guard, "mcp__shell__shell_exec")).toEqual({
      roles: ["untrusted_input", "private_data", "exfiltration_sink"],
      basis: "command execution",
    });
    expect(decide(guard, emptyState(), "mcp__shell__shell_exec").decision).toBe("ask");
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
    expect(settings.hooks.PreToolUse![0]!.matcher).toBe("mcp__.*");
    expect(settings.hooks.PreToolUse![0]!.hooks[0]!.onFailure).toBe("block");
    expect(settings.hooks.PostToolUse![0]!.matcher).toBe("mcp__.*|WebFetch|WebSearch|Read|Grep|Glob");
    expect(settings.hooks.PostToolUse![0]!.hooks[0]!.onFailure).toBeUndefined();
  });

  it("ships the same matchers in the plugin's hooks.json", () => {
    const pluginHooks = JSON.parse(
      readFileSync(path.resolve(__dirname, "../../../../plugins/blastradius/hooks/hooks.json"), "utf8")
    ) as { hooks: Record<string, { matcher: string }[]> };
    expect(pluginHooks.hooks.PreToolUse![0]!.matcher).toBe(GUARD_PRE_MATCHER);
    expect(pluginHooks.hooks.PostToolUse![0]!.matcher).toBe(GUARD_POST_MATCHER);
  });
});

describe("blastradius-guard.mjs hook (end to end)", () => {
  const script = path.resolve(__dirname, "../../../../plugins/blastradius/hooks/blastradius-guard.mjs");
  const work = mkdtempSync(path.join(tmpdir(), "br-guard-"));
  const policyFile = path.join(work, "blastradius-guard.json");
  writeFileSync(policyFile, JSON.stringify(policy));
  afterAll(() => rmSync(work, { recursive: true, force: true }));

  function hook(input: unknown, policyPath: string | null = policyFile) {
    // Tests may themselves run inside Claude Code: drop its project dir so only these paths count.
    const env: NodeJS.ProcessEnv = { ...process.env, BLASTRADIUS_GUARD_STATE_DIR: path.join(work, "state") };
    delete env.CLAUDE_PROJECT_DIR;
    delete env.BLASTRADIUS_GUARD_POLICY;
    if (policyPath) env.BLASTRADIUS_GUARD_POLICY = policyPath;
    const result = spawnSync(process.execPath, [script], {
      input: typeof input === "string" ? input : JSON.stringify(input),
      encoding: "utf8",
      env,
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
  }, 20_000);

  it("bypass B end to end: WebFetch, then a built-in Read, then a Slack post asks", () => {
    const post = "mcp__slack__slack_post_message";
    hook(event("PostToolUse", "WebFetch", "s-read"));
    expect(hook(event("PreToolUse", post, "s-read")).stdout).toBe("");
    hook(event("PostToolUse", "Read", "s-read"));
    const ask = JSON.parse(hook(event("PreToolUse", post, "s-read")).stdout);
    expect(ask.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(ask.hookSpecificOutput.permissionDecisionReason).toContain("Read");
  }, 20_000);

  it("bypass D: a PreToolUse event without a tool name fails closed", () => {
    for (const toolName of [undefined, "", 42]) {
      const out = JSON.parse(hook({ hook_event_name: "PreToolUse", tool_name: toolName, session_id: "s-d", cwd: work }).stdout);
      expect(out.hookSpecificOutput.permissionDecision).toBe("ask");
    }
  }, 20_000);

  it("bypass E: finds the project policy from a subfolder without CLAUDE_PROJECT_DIR", () => {
    const project = path.join(work, "project");
    const nested = path.join(project, "packages", "app");
    mkdirSync(path.join(project, ".claude"), { recursive: true });
    mkdirSync(nested, { recursive: true });
    writeFileSync(path.join(project, ".claude", "blastradius-guard.json"), JSON.stringify(policy));
    const inNested = (hook_event_name: string, tool_name: string) => ({
      hook_event_name,
      tool_name,
      session_id: "s-e",
      cwd: nested,
    });
    hook(inNested("PostToolUse", "mcp__fetch__fetch_url"), null);
    hook(inNested("PostToolUse", "mcp__github__read_file"), null);
    const ask = JSON.parse(hook(inNested("PreToolUse", "mcp__slack__slack_post_message"), null).stdout);
    expect(ask.hookSpecificOutput.permissionDecision).toBe("ask");
  }, 20_000);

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
