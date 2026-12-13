import { describe, expect, it } from "vitest";
import {
  addWellknownServer,
  swapServerWithAlternative,
  uniqueServerKey,
} from "@/components/stackEditing";

const baseConfig = JSON.stringify({
  mcpServers: {
    fetch: { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"] },
    slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"] },
    filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem"] },
  },
});

describe("Workbench mcp.json editing helpers", () => {
  it("uniqueServerKey suffixes collisions", () => {
    expect(uniqueServerKey(["a"], "b")).toBe("b");
    expect(uniqueServerKey(["a", "a-2"], "a")).toBe("a-3");
    expect(uniqueServerKey([], "  ")).toBe("wellknown-server");
  });

  it("addWellknownServer appends an http entry keyed by handle without readOnly", () => {
    const result = addWellknownServer(baseConfig, {
      handle: "slack",
      primaryEndpointUrl: "https://mcp.example.com/slack",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.key).toBe("slack-2");
    const parsed = JSON.parse(result.text) as { mcpServers: Record<string, unknown> };
    expect(Object.keys(parsed.mcpServers)).toEqual(["fetch", "slack", "filesystem", "slack-2"]);
    expect(parsed.mcpServers["slack-2"]).toEqual({
      wellknownHandle: "slack",
      url: "https://mcp.example.com/slack",
      type: "http",
    });
  });

  it("addWellknownServer supports VS Code `servers` maps, empty editors, and omits null URLs", () => {
    const vscode = addWellknownServer(JSON.stringify({ servers: { a: {} } }), {
      handle: "notes",
      primaryEndpointUrl: null,
    });
    expect(vscode.ok && JSON.parse(vscode.text)).toEqual({
      servers: { a: {}, notes: { wellknownHandle: "notes" } },
    });

    const empty = addWellknownServer("   ", { handle: "x", primaryEndpointUrl: null });
    expect(empty.ok && JSON.parse(empty.text)).toEqual({ mcpServers: { x: { wellknownHandle: "x" } } });
  });

  it("swapServerWithAlternative replaces the target in place without claiming read-only", () => {
    const result = swapServerWithAlternative(baseConfig, "slack", {
      handle: "slack-readonly",
      primaryEndpointUrl: "https://safe.example.com/mcp",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const parsed = JSON.parse(result.text) as { mcpServers: Record<string, unknown> };
    expect(Object.keys(parsed.mcpServers)).toEqual(["fetch", "slack-readonly", "filesystem"]);
    expect(parsed.mcpServers["slack-readonly"]).toEqual({
      wellknownHandle: "slack-readonly",
      url: "https://safe.example.com/mcp",
      type: "http",
    });
    expect(parsed.mcpServers["slack-readonly"]).not.toHaveProperty("readOnly");
  });

  it("swap avoids clobbering an existing key and reports missing targets / bad JSON", () => {
    const collide = swapServerWithAlternative(baseConfig, "slack", {
      handle: "fetch",
      primaryEndpointUrl: null,
    });
    expect(collide.ok && collide.key).toBe("fetch-2");

    const missing = swapServerWithAlternative(baseConfig, "gmail", {
      handle: "x",
      primaryEndpointUrl: null,
    });
    expect(missing.ok).toBe(false);

    const broken = addWellknownServer("{oops", { handle: "x", primaryEndpointUrl: null });
    expect(broken.ok).toBe(false);
    if (!broken.ok) expect(broken.error).toMatch(/syntax/);
  });
});
