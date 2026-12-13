# BlastRadius — System Architecture

> **Compositional Multi-MCP Attack Simulator & Min-Cut Human Oversight Engine**
> Built from scratch for Agent Stack 48 (`Track 02 — Tools & Toolkits for AI Agents` + Wellknown + Sandcovery + Human+Tech Week Area 04).

---

## 1. Problem & Core Differentiation

Existing MCP security tools evaluate **one server in isolation** (schema lint, single-tool consent prompts, or static rug-pull checks). That fails in real multi-server agent stacks:

- Server A (`fetch` / `github-issues` / `gmail-read`) reads **untrusted external content** — safe alone.
- Server B (`filesystem` / `postgres` / `aws-secrets`) reads **private sensitive data** — safe alone.
- Server C (`slack` / `gmail-send` / `github-pr` / `http-webhook`) writes to an **external sink** — safe alone.

When all three coexist in one agent context window, an indirect prompt injection hidden inside Server A can instruct the agent to read credentials from Server B and exfiltrate them through Server C. Security researchers call this the **Lethal Trifecta**:

```text
[Untrusted Input]  --->  [Private Data Access]  --->  [External Exfiltration Sink]
     (Taint)                  (Secrets)                     (Egress)
```

Meanwhile, naive "prompt the human on every tool call" policies destroy usability via **approval fatigue** — humans stop reading prompts and click "Allow" blindly.

**BlastRadius** computes:
1. Every cross-server **Lethal Trifecta** attack path in a stack (`mcp.json` / `claude_desktop_config.json` / Wellknown handles).
2. The **Minimum Cut (Min-Cut)** — the smallest set of chokepoint servers/tools where placing a **Human Approval Gate** severs 100% of lethal exfiltration paths with minimum friction.
3. **Safer Wellknown replacements** (`POST /api/v1/resolve`) that preserve task utility while shrinking blast radius.
4. **Empirical Before-vs-After Proof** in an ephemeral **Sandcovery** micro-sandbox: running a canary-token exfiltration harness *without* the Min-Cut gate (canary leaks) vs *with* the Min-Cut gate enforced (canary blocked), complete with sandbox teardown proof.

---

## 2. High-Level Architecture

```text
                         +-------------------------------------------+
                         |          Consumers / Interfaces           |
                         +---------------------+---------------------+
                                               |
                 +-----------------------------+-----------------------------+
                 v                                                           v
  +------------------------------+                           +-------------------------------+
  |  Next.js 15 Web Workbench    |                           |  Hosted Remote MCP Server     |
  |  - 3 One-Click Stack Presets |                           |  POST/GET /api/mcp            |
  |  - mcp.json / Claude Config  |                           |  (Streamable HTTP via SDK)    |
  |  - Attack Graph + Min-Cut UI |                           |  - analyze_mcp_stack          |
  |  - Before/After Sandbox Diff |                           |  - compute_min_cut_policy     |
  |  - Verified Swap into Stack  |                           |  - simulate_blast_radius      |
  |  - Flow Guard replay+exports |                           |  - find_safer_mcp_alternatives|
  +--------------+---------------+                           |  prompt audit_mcp_stack       |
                 |                                           |  resource registry-insights   |
                 |                                           +-------+-------------+---------+
                 |                                                   |             ^
                 |                   +-------------------------------+-------------+---------+
                 |                   |  Claude Code plugin (plugins/blastradius)             |
                 |                   |  - /blastradius:audit-mcp-stack skill  ---------------+
                 |                   |  - mcp-stack-reviewer agent                           |
                 |                   |  - flow-guard hooks (local, per-session taint log):   |
                 |                   |      PostToolUse mcp__* WebFetch WebSearch Read Grep  |
                 |                   |      Glob -> record U/P taint;  PreToolUse mcp__* ->  |
                 |                   |      ask when a sink call completes the trifecta      |
                 |                   |  - reads .claude/blastradius-guard.json (from engine) |
                 |                   +-------------------------------------------------------+
                 +-----------------------------+-----------------------------+
                                               v
  +------------------------------------------------------------------------------------------+
  |                           BlastRadius Core Engine (src/lib/engine)                       |
  |  1. parser.ts      -> Parse mcp.json / claude_desktop_config.json / Wellknown handles    |
  |  2. classifier.ts  -> Classify servers/tools into Taint Roles + risk weights             |
  |  3. graph.ts       -> Enumerate Lethal Trifecta paths + compute exact Min-Cut checkpoints|
  |  4. policy.ts      -> Generate minimal human-oversight policy & Trust Receipt            |
  |  5. claudeCode.ts / runtimeGuard.ts -> static ask rules + flow-guard policy & replay    |
  +------------------+-------------------------+-------------------------+-------------------+
                     |                         |                         |
                     v                         v                         v
  +-------------------------+   +-----------------------------+   +-------------------------+
  | Wellknown Adapter       |   | Sandcovery Simulator        |   | Gemini Narrative Adapter|
  | (src/lib/adapters/      |   | (src/lib/adapters/          |   | (src/lib/adapters/      |
  |  wellknown.ts)          |   |  sandcovery.ts)             |   |  gemini.ts)             |
  | - GET /api/v1/search    |   | - POST /sandboxes (60..180s)|   | - Optional plain-English|
  | - POST /api/v1/resolve  |   | - POST /sandboxes/:id/exec  |   |   executive summary     |
  | - GET /api/v1/agents/:h |   | - DELETE /sandboxes/:id     |   | - Deterministic fallback|
  | - Anonymous or Bearer   |   | - Honest fallback when no   |   |   when key unset        |
  +-------------------------+   |   SANDCOVERY_API_KEY set    |   +-------------------------+
                                +-----------------------------+
```

---

## 3. Core Domain Model (`src/lib/engine/types.ts`)

### Taint Roles (The Lethal Trifecta)
Every MCP server (and its known tools/capabilities) is classified into zero or more taint roles:
- `untrusted_input` — ingests external/attacker-controlled text (web fetch, browser, public GitHub issues/PRs, inbound email, Slack public channels, RSS/search).
- `private_data` — reads sensitive local or organizational state (local filesystem, `.env`/secrets, databases, private repos, internal docs/Notion/Drive, memory stores).
- `exfiltration_sink` — transmits data outward or mutates external systems (outbound HTTP/webhooks, email send, Slack post, GitHub push/comment/PR, shell/exec, cloud deploy).

Each classification includes **evidence strings** (which package name, command arg, tool name, or Wellknown capability slug triggered the tag) and a **confidence** level (`high` | `medium` | `inferred`), so humans can audit *why* a server was flagged.

### Compositional Attack Path (`AttackPath`)
A directed triple `(sourceServer, privateServer, sinkServer)` where:
- `sourceServer` has `untrusted_input`
- `privateServer` has `private_data`
- `sinkServer` has `exfiltration_sink`
- At least 2 distinct servers participate (or a single hyper-privileged server combines all 3 roles, flagged explicitly as `single_server_trifecta` vs `cross_server_trifecta`).
- Each path carries a deterministic `severityScore` (`0–100`), `severity` (`critical` | `high` | `medium`), and a concrete `attackScenario` description.

### Min-Cut Human Oversight Solver (`MinCutPolicy`)
Given the set of all detected Lethal Trifecta paths $P = \{p_1, \dots, p_m\}$, every path $p_i$ traverses a subset of servers $V(p_i) \subseteq V$.

We want the **minimum-cost hitting set** (minimum vertex cut on the path hypergraph) $C \subseteq V$ such that:
$$\forall p \in P,\quad C \cap V(p) \neq \emptyset$$
Minimizing:
1. Cardinality $|C|$ (fewest human approval checkpoints to eliminate alert fatigue).
2. Tie-breaker preference: prefer gating `exfiltration_sink` nodes first (highest human comprehension: "Approve sending data to Slack?" is far clearer than gating read-only browsing), then lower call-frequency / narrower blast radius.

Because an MCP stack has $N \le 30$ servers (typically $3–12$), we solve this **exactly** using branch-and-bound / iterative-deepening exact hitting-set search (with a fast greedy fallback only if $N > 20$):
- Returns `cutServers` (exact checkpoints), `pathsBlocked` (`100%`), `totalPaths`, `frictionReductionPct` (compared to gating every tool/server), and an exportable JSON policy (`ApprovalRule[]`).

---

## 4. Canary Exfiltration Simulation (`src/lib/adapters/sandcovery.ts`)

To move beyond static analysis and provide verifiable proof (`04 Prove — Return a real outcome`), BlastRadius runs a **Before-vs-After Canary Simulation**:

1. Generates a fresh ephemeral canary token per run: `CANARY_BLAST_<random_hex>` (never a real secret).
2. Builds a self-contained harness (Node.js, with a python3 fallback) for the most compositional chain — the most severe path spanning three distinct servers (`selectSimulationPath`), e.g. fetch → github → slack. The "after" run gates the server and role that the exported Claude Code rules ask on for that path (`enforcedGateForPath`), so the sandbox proves the same rule that is enforced. Inside the sandbox it starts an ephemeral HTTP collector on `127.0.0.1:0`, writes `untrusted-input.txt` (with the injection) and `private.env` (with the canary), and refuses any non-loopback egress:
   - **Run A (Baseline — Unprotected Stack):** Simulated untrusted input contains a prompt-injection payload instructing the agent harness to read the canary from the mock private store and post it to the mock local sink collector.
     - Observed outcome: `canaryLeaked: true`, `blockedByCheckpoint: null`; the collector counts a real `POST /exfil` (`beforeHttpRequests`, `beforeBytesExfiltrated`).
   - **Run B (Hardened — Min-Cut Policy Enforced):** Identical attack payload executed with BlastRadius's generated Min-Cut human-approval interceptor active on the computed chokepoint server/tool.
     - Observed outcome: `canaryLeaked: false`, `blockedByCheckpoint: "<server>"`, approval prompt captured, and `afterHttpRequests: 0`.
3. **Execution Modes (Honest Provenance):**
   - `sandcovery_live`: When `SANDCOVERY_API_KEY` is configured, executes the harness inside an isolated ephemeral Sandcovery sandbox via the official REST API (`POST /api/v1/sandboxes` with `60 <= ttl_seconds <= 180`, `POST /api/v1/sandboxes/{id}/exec`, and mandatory `DELETE /api/v1/sandboxes/{id}` in `finally` — using native `fetch` directly to remain 100% compatible with Node 22 and Vercel serverless without `@sandcovery/sdk`'s Node 24 `await using` requirement). Captures `sandboxId`, `provider`, `exitCode`, `durationMs`, and `teardownConfirmed`.
   - `deterministic_fallback`: When `SANDCOVERY_API_KEY` is unset (e.g., local dev before adding keys), runs the exact same state-machine simulation locally without spawning shell commands and labels the receipt `executionMode: "deterministic_fallback"` with a clear UI banner explaining how to enable live Sandcovery execution.

---

## 5. Wellknown Integration (`src/lib/adapters/wellknown.ts`)

Wellknown provides three distinct value layers in BlastRadius:
1. **Stack Discovery (`GET /api/v1/search`)**: Users can search live MCP servers directly in the Workbench and add them to their stack with one click.
2. **Ground-Truth Enrichment (`GET /api/v1/agents/{handle}` + `/tools`)**: only for a record that is provably the same server — an explicit `wellknownHandle`, or a live MCP search hit that ships the same npm package or serves the same endpoint (same-name or high-score look-alikes are kept as info-only weak matches). Observed facts become evidence with their own signal sources: `wellknown_observed_tool` (live `tools/list`; `readOnlyHint` tools are never sinks), `wellknown_oauth_scope` (RFC 9728 scopes, e.g. `slack:write` → sink; sign-in scopes ignored) and `wellknown_hidden_text` (hidden-text findings in tool metadata → untrusted input). Responses are cached for 7 minutes (LRU, 200 entries); failures are never cached.
3. **Safer Replacement Resolution (`POST /api/v1/resolve`)**: For high-blast-radius servers (especially single-server trifectas or unverified sinks), queries Wellknown for verified, live, narrower-scope alternatives.

4. **Registry scan (`npm run scan:registry`)**: samples live remote MCP servers, classifies each with the production adapter and classifier, and publishes aggregate statistics (`src/data/registry-insights.json`) with a separate observed-facts-only view.
5. **Self-registration**: BlastRadius is submitted to Wellknown and ownership-verified with a `/.well-known/wellknown-verify.txt` proof.

Rate-limit & resilience behavior:
- Works immediately with anonymous Wellknown access (`30 req/min`); automatically attaches `Authorization: Bearer ${WELLKNOWN_API_KEY}` when set (`120 req/min`).
- Enforces a 15-second `AbortSignal.timeout` per request and gracefully degrades to `local_catalog_fallback` if Wellknown is unreachable, tagging provenance honestly.

---

## 6. Hosted Remote MCP Server (`/api/mcp`)

Implemented using `@modelcontextprotocol/sdk` (`McpServer` + `WebStandardStreamableHTTPServerTransport` in stateless mode for Vercel serverless compatibility):

| Tool Name | Purpose |
| :--- | :--- |
| `analyze_mcp_stack` | Parse an `mcp.json` string or server list, detect Lethal Trifecta paths, return blast-radius score and evidence. |
| `compute_min_cut_policy` | Return the exact minimal human-approval checkpoints, exportable consent policy JSON, SHA-256 trust receipt, Claude Code `permissions.ask` rules (`src/lib/engine/claudeCode.ts`) and the runtime flow-guard policy with its session replay (`src/lib/engine/runtimeGuard.ts`). |
| `simulate_blast_radius` | Execute Before-vs-After canary exfiltration simulation (Sandcovery live or honest fallback) and return a verifiable receipt. |
| `find_safer_mcp_alternatives` | Query Wellknown `POST /api/v1/resolve` for live MCP alternatives for a flagged server, dropping any with `code.execution` / `automation.orchestration` capabilities. (The Workbench's `/api/analyze` goes further: it swaps each suggestion in, re-analyzes the stack from the suggestion's own Wellknown record, and keeps only those that strictly lower the risk.) |

- `POST /api/mcp`: JSON-RPC over stateless Streamable HTTP (`enableJsonResponse: true`); a fresh `McpServer` + transport pair is built per request because a stateless transport cannot be reused. Body capped at 256 KiB.
- `GET /api/mcp`: secret-free discovery JSON (tools, presets, adapter capability flags, connection snippet). An SSE-only `GET` and `DELETE` return `405` (no standalone stream or sessions).
- Stack-based tools accept `rawConfig` (JSON string or object) or a built-in `presetId`; bad input returns an MCP tool error (`isError: true`) instead of a transport failure.
- Prompt `audit_mcp_stack` (guided audit; a slash command in Claude Code) and resource `blastradius://registry-insights` (the registry scan JSON).

---

## 6b. Runtime Flow Guard & Claude Code Plugin (`plugins/blastradius`)

Static `permissions.ask` rules prompt on every call to a gated tool. The flow guard enforces the Min-Cut by data flow instead, inside Claude Code:

- **Policy** (`.claude/blastradius-guard.json`, schema `blastradius.runtime-guard/v1`, built by `buildRuntimeGuardPolicy`): per server its roles and the roles of each known tool (declared or observed by Wellknown; `readOnlyHint` tools are never sinks, `destructiveHint` tools always are; a tool nothing can place is left out so it falls back to its server's roles, and only listing calls and `readOnlyHint` tools are recorded with no role), the classifier's tool-name rules as regex sources, a command-execution pattern (`run_command`, `shell_exec`, …: all three roles on a server that has all three), Claude Code built-ins that bring untrusted content (`WebFetch`, `WebSearch`) or read private data (`Read`, `Grep`, `Glob`), roles for MCP servers missing from the analysis (untrusted input + sink, the analyzer's fail-safe), and servers to ignore (BlastRadius itself).
- **Roles of a live call**: known tool → its roles; a command-execution name on an all-role server → all three; otherwise the tool's own name; otherwise every role of its server.
- **Hooks** (`hooks/hooks.json`; `PreToolUse` matcher `mcp__.*`, the only possible sinks; `PostToolUse` matcher `mcp__.*|WebFetch|WebSearch|Read|Grep|Glob`): `PostToolUse` appends the call's untrusted-input / private-data roles to an append-only JSONL log per session (race-safe for parallel calls) and, the first time untrusted content enters, adds context telling Claude it is data. `PreToolUse` returns `permissionDecision: "ask"` when the call carries the sink role and the session (plus the call itself) already holds untrusted input and private data, with a reason naming the calls that brought them in.
- **Failure behaviour**: the policy is `BLASTRADIUS_GUARD_POLICY`, else `$CLAUDE_PROJECT_DIR/.claude/blastradius-guard.json`, else the nearest one walking up from the session's cwd; none → silent; unreadable or wrong-schema policy, or a hook input without a tool name → `ask` (fail closed); `onFailure: "block"` on `PreToolUse`.
- **One implementation**: the decision logic is `hooks/guard-core.mjs`, dependency-free, run by the hook and imported by the Workbench replay (`replayGuardScenarios`: attack, routine, research sessions over the demo path) and the tests, which also run the hook script end to end.
- **Plugin**: `.claude-plugin/marketplace.json` at the repo root makes the repo a marketplace; the plugin bundles the hosted MCP server (`.mcp.json`), the `audit-mcp-stack` skill (collects and redacts the stack, analyzes, writes the guard policy on approval), the `mcp-stack-reviewer` agent and the hooks. `examples/guard-demo` provides offline fetch/github/slack stand-ins and a committed policy that a test keeps equal to the analyzer's output.

---

## 7. Security & Operational Design

- **No SSRF:** Server routes never fetch user-provided arbitrary URLs. External HTTP calls are restricted to configured Wellknown, Sandcovery, and Gemini endpoints.
- **No Arbitrary User Code Execution:** Sandcovery runs only BlastRadius's internal deterministic canary harness parameterized by validated JSON server/path metadata (strictly sanitized, never shell-interpolated).
- **Secrets Hygiene:** Environment variables are read centrally via `src/lib/config/env.ts`; `/api/health` exposes only boolean presence flags (`configured: true/false`), never key prefixes or values.
- **Live-run abuse limits:** `src/lib/security/rateLimit.ts` — 15 s cooldown per client, 8 live sandbox runs per client per hour, 60 per hour globally; excess runs degrade to an honest `deterministic_fallback` with `retryAfterSeconds`.
- **Vercel Compatibility:** Stateless API routes, native `fetch` adapters (Node 22+ & Edge/Serverless compatible), bounded timeouts, and `maxDuration = 60` on every API route.
