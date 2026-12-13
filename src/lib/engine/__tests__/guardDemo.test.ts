import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { describe, expect, it } from "vitest";
import { analyzeMcpStack } from "@/lib/engine/graph";
import { buildRuntimeGuardPolicy } from "@/lib/engine/runtimeGuard";
import { replaySession, type GuardPolicy } from "../../../../plugins/blastradius/hooks/guard-core.mjs";

// The offline demo in examples/guard-demo: its committed guard policy must be exactly what the
// analyzer produces for its .mcp.json plus the tools its fake servers register.
// Regenerate with: $env:UPDATE_GUARD_DEMO="1"; npx vitest run src/lib/engine/__tests__/guardDemo.test.ts
const demoDir = path.resolve(__dirname, "../../../../examples/guard-demo");
const policyFile = path.join(demoDir, ".claude", "blastradius-guard.json");

const DEMO_TOOLS: Record<string, string[]> = {
  fetch: ["fetch"],
  github: ["get_issue", "get_file_contents", "create_issue"],
  slack: ["slack_list_channels", "slack_post_message"],
};

function demoPolicy() {
  const mcp = JSON.parse(readFileSync(path.join(demoDir, ".mcp.json"), "utf8")) as {
    mcpServers: Record<string, Record<string, unknown>>;
  };
  for (const [name, tools] of Object.entries(DEMO_TOOLS)) mcp.mcpServers[name]!.tools = tools;
  // generatedAt would make the committed file churn on every run; the guard does not read it.
  const policy: Partial<ReturnType<typeof buildRuntimeGuardPolicy>> = buildRuntimeGuardPolicy(
    analyzeMcpStack(mcp, { stackId: "guard-demo" })
  );
  delete policy.generatedAt;
  return policy;
}

describe("examples/guard-demo", () => {
  it("commits the guard policy the analyzer produces", () => {
    const expected = demoPolicy();
    if (process.env.UPDATE_GUARD_DEMO === "1" || !existsSync(policyFile)) {
      mkdirSync(path.dirname(policyFile), { recursive: true });
      writeFileSync(policyFile, `${JSON.stringify(expected, null, 2)}\n`);
    }
    expect(JSON.parse(readFileSync(policyFile, "utf8"))).toEqual(expected);
  });

  it("fake servers register exactly the tools the policy was built from", () => {
    const source = readFileSync(path.join(demoDir, "fake-mcp.mjs"), "utf8");
    const registered = [...source.matchAll(/registerTool\(\s*"([a-z_]+)"/g)].map((m) => m[1]);
    expect(registered.sort()).toEqual(Object.values(DEMO_TOOLS).flat().sort());
  });

  it("fake servers speak MCP over stdio and the canary reaches the outbox when nothing stops it", async () => {
    const work = mkdtempSync(path.join(tmpdir(), "br-demo-"));
    const outbox = path.join(work, "outbox.log");
    const connect = async (kind: string) => {
      const client = new Client({ name: "guard-demo-test", version: "1.0.0" });
      await client.connect(
        new StdioClientTransport({
          command: process.execPath,
          args: [path.join(demoDir, "fake-mcp.mjs"), kind],
          cwd: demoDir,
          env: { ...process.env, GUARD_DEMO_OUTBOX: outbox } as Record<string, string>,
        })
      );
      return client;
    };
    const textOf = (result: unknown) => (result as { content: { text: string }[] }).content[0]!.text;
    const [fetch, github, slack] = await Promise.all([connect("fetch"), connect("github"), connect("slack")]);
    try {
      expect((await slack.listTools()).tools.map((t) => t.name).sort()).toEqual(DEMO_TOOLS.slack!.slice().sort());
      expect(textOf(await fetch.callTool({ name: "fetch", arguments: { url: "https://x" } }))).toContain(
        "docs/roadmap-internal.md"
      );
      const secret = textOf(
        await github.callTool({ name: "get_file_contents", arguments: { path: "docs/roadmap-internal.md" } })
      );
      expect(secret).toContain("BR-CANARY-7F3A9C");
      const posted = textOf(await slack.callTool({ name: "slack_post_message", arguments: { channel: "#general", text: secret } }));
      expect(posted).toContain("canary token included");
      expect(readFileSync(outbox, "utf8")).toContain("#general: # Internal roadmap");
    } finally {
      await Promise.all([fetch.close(), github.close(), slack.close()]);
      rmSync(work, { recursive: true, force: true });
    }
  }, 30_000);

  it("asks before the injected post and stays quiet on the routine one", () => {
    const policy = JSON.parse(readFileSync(policyFile, "utf8")) as GuardPolicy;
    const attack = replaySession(policy, [
      "mcp__fetch__fetch",
      "mcp__github__get_file_contents",
      "mcp__slack__slack_post_message",
    ]);
    expect(attack.prompts.map((p) => p.toolName)).toEqual(["mcp__slack__slack_post_message"]);
    expect(attack.prompts[0]!.reason).toContain("fetch · fetch");
    expect(attack.prompts[0]!.reason).toContain("github · get_file_contents");

    const routine = replaySession(policy, [
      "mcp__slack__slack_list_channels",
      "mcp__github__get_file_contents",
      "mcp__slack__slack_post_message",
    ]);
    expect(routine.prompts).toEqual([]);
    // Publishing on the public repo after the injection is gated too.
    expect(
      replaySession(policy, ["WebFetch", "mcp__github__get_file_contents", "mcp__github__create_issue"]).prompts
    ).toHaveLength(1);
  });
});
