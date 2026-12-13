---
name: audit-mcp-stack
description: Audit the MCP servers this Claude Code project uses for cross-server Lethal Trifecta paths (untrusted input -> private data -> exfiltration sink), compute the Min-Cut human-approval gates, and turn on the BlastRadius flow guard. Use when the user asks whether their MCP setup is safe, adds or removes an MCP server, or worries about prompt injection or data exfiltration across MCP servers.
---

# Audit the MCP stack with BlastRadius

BlastRadius finds attack paths that only exist when several MCP servers share one agent: one server
brings attacker-controlled text into the context, another reads private data, a third can send data
out. It computes the smallest set of human-approval gates (Min-Cut) that breaks every such path, and
this plugin's flow guard enforces it at runtime, asking only when a call would complete the chain.

The tools below belong to the BlastRadius MCP server this plugin connects
(`https://blastradius-beta.vercel.app/api/mcp`). In Claude Code they appear as
`mcp__plugin_blastradius_blastradius__<tool>`.

## 1. Collect the stack

Merge the `mcpServers` maps the user actually runs. Read only these files:

- `.mcp.json` in the project root (project scope).
- `~/.claude.json`: the top-level `mcpServers` and `projects["<this project's absolute path>"].mcpServers`.
- Claude Desktop, only if the user asks: `%APPDATA%\Claude\claude_desktop_config.json` (Windows) or
  `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS).

Before anything leaves this machine, redact it:

- Replace every value under `env` and `headers` with `"<redacted>"`. Keep the keys: they are evidence.
- Drop query strings from `url` values, and replace any argument that looks like a credential
  (`--token=...`, `--api-key ...`, long random strings) with `"<redacted>"`.

If this session already lists tools for a server (`mcp__<server>__<tool>`), add their names to that
server as `"tools": [...]`. Tool names let BlastRadius gate one tool instead of a whole server.

Tell the user in one line which servers you are about to send to the hosted analyzer.

## 2. Analyze and cut

1. Call `analyze_mcp_stack` with `rawConfig` set to the redacted `{ "mcpServers": { ... } }`.
   Report the risk grade, the number of lethal paths, and the top path in plain words
   (for example: "a web page read by `fetch` can make the agent read a private repo through `github`
   and post it to Slack").
2. Call `compute_min_cut_policy` with the same `rawConfig`. Report the checkpoints and the prompt
   reduction, and quote `optimalitySummary` verbatim: it is the proof that no smaller gate set works. Its result carries two enforcement options:
   - `claudeCodeRuntimeGuard.policy`: the flow guard policy (recommended). It asks only when the
     session has already taken in untrusted input and read private data, and a call can send data out.
     `claudeCodeRuntimeGuard.replay` shows how many prompts it saves against the static rules.
   - `claudeCodePermissions.settings`: static `permissions.ask` rules that prompt on every gated call.

## 3. Enforce (ask first)

Ask the user before writing any file. On their yes:

- Flow guard: write `claudeCodeRuntimeGuard.policy` verbatim, as JSON, to `.claude/blastradius-guard.json`.
  This plugin's hook reads it on the next tool call; no restart is needed.
- Static rules (only if the user wants them too): merge the `ask` entries into
  `permissions.ask` of `.claude/settings.json` without removing existing entries.

If server keys in the user's config differ from the names in the result, use the user's keys.

## 4. Optional proof and remediation

- `simulate_blast_radius`: Before-vs-After canary exfiltration run in an ephemeral Sandcovery sandbox
  (or an honestly labeled deterministic fallback). Quote its `executionMode`; never present a
  fallback as a live sandbox run.
- `find_safer_mcp_alternatives` with the gated server's name: live, narrower-scope replacements from
  the Wellknown registry.

## Ground rules

- Never send unredacted secrets to any tool.
- Report each result's provenance field (`dataSource`, `executionMode`) as returned.
- The guard is a speed bump for the human, not a sandbox: say so if the user asks whether it makes
  the stack safe. Removing a server from the chain, or swapping it for a narrower one, is stronger.
