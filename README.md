# BlastRadius

**Compositional Multi-MCP Attack Simulator & Min-Cut Human Oversight Engine**

[![CI](https://github.com/Aspart7/blastradius-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Aspart7/blastradius-mcp/actions/workflows/ci.yml) [![Wellknown: live](https://wellknown.network/agents/blastradius/badge.svg)](https://wellknown.network/agents/blastradius)

| | |
|---|---|
| **Live demo (Web Workbench)** | **https://blastradius-beta.vercel.app** |
| **Hosted remote MCP server** | `https://blastradius-beta.vercel.app/api/mcp` (Streamable HTTP, stateless) |
| **Health / adapter status** | https://blastradius-beta.vercel.app/api/health |
| **Wellknown record (ownership-verified)** | https://wellknown.network/agents/blastradius |
| **Claude Code plugin** (skill + flow-guard hooks + hosted MCP) | `claude plugin install blastradius --marketplace Aspart7/blastradius-mcp` |

```bash
# Just the MCP tools:
claude mcp add --transport http blastradius https://blastradius-beta.vercel.app/api/mcp
# Or the full plugin (audit skill, runtime flow guard, MCP server), from a terminal:
claude plugin install blastradius --marketplace Aspart7/blastradius-mcp
# ...or from inside Claude Code:
/plugin marketplace add Aspart7/blastradius-mcp
/plugin install blastradius@blastradius
```

[![BlastRadius Workbench: the Engineering Copilot stack scores 89 CRITICAL with 12 cross-server Lethal Trifecta chains, cut by 2 Min-Cut human gates](./docs/pitch/workbench-shot.png)](https://blastradius-beta.vercel.app)

> Built from scratch for **Agent Stack 48**: `Track 02 — Tools & Toolkits for AI Agents`, plus the **Wellknown**, **Sandcovery** and **Human+Tech Week (Area 04: Human+AI Collaboration & Trust)** bounties.

---

## The problem

Single-server MCP scanners ask *"is this server safe?"* The real failure mode is **composition**: a web fetcher, a filesystem server and a Slack bot are each fine alone, but in one agent they form the **Lethal Trifecta**:

```text
Untrusted Input  ──▶  Private Data  ──▶  External Exfiltration Sink
(prompt injection)    (secrets, code)     (post, push, webhook)
```

One injected sentence in a fetched page or GitHub issue can make the agent read `.env` and post it to Slack. Approving *every* tool call doesn't fix it either: people click "Allow" on autopilot after the tenth prompt.

### This already happened

- **GitHub MCP, May 2025.** [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability) showed a malicious issue in a public repository steering an agent with the official GitHub MCP server into reading the user's private repositories and publishing what it found in a pull request on the public repo.
- **Supabase MCP, July 2025.** [General Analysis](https://www.generalanalysis.com/blog/supabase-mcp-blog) planted instructions in a support ticket; when a developer asked Cursor to review open tickets, the agent, running as `service_role`, read the `integration_tokens` table and wrote it back into the ticket thread the attacker could read (demo data).
- **The name.** Simon Willison called this combination [the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (private data, untrusted content, external communication) and pointed out that MCP invites users to mix tools from different sources.

In both incidents every tool did what it was built to do. The leak came from the combination, which is what BlastRadius analyzes.

## What BlastRadius does

1. **Ingest** any `mcp.json` / `.mcp.json` / `claude_desktop_config.json` (or a Wellknown handle, or a 1-click preset). Env values are stripped on parse; only key names are kept.
2. **Enrich** each server from the **Wellknown** registry — but only when the registry record is provably the *same* server (same npm package or same endpoint). What Wellknown *observed* on the live server is evidence of its own: the real `tools/list` with `readOnlyHint` / `destructiveHint` annotations, the OAuth scopes the endpoint advertises (`slack:write` → sink), and Wellknown's hidden-text scan of tool metadata (tool poisoning → untrusted input).
3. **Analyze** every cross-server Lethal Trifecta path and compute the **exact Min-Cut**: the smallest set of human checkpoints that severs 100% of paths, with a **certificate of optimality**. If *k* lethal chains share no server, every gate set needs at least *k* gates; when that number equals the cut, the cut is provably minimal and anyone can check it by eye (on *Engineering Copilot*: `fetch → filesystem → slack` and `github` alone, so 2 gates is the minimum). When no such packing reaches the cut, the certificate says the exact hitting-set search proves it instead.
4. **Enforce** the cut at runtime with the **flow guard**, a Claude Code hook that asks a human only when a call would complete a Lethal Trifecta *in the current session*, and says which earlier calls brought the untrusted input and the private data in. Or export it as static Claude Code `permissions.ask` rules, a Human Oversight Policy, a SHA-256 Trust Receipt, or a GitHub Action that fails risky PRs.
5. **Recommend** live replacements via Wellknown `POST /api/v1/resolve`, but only after proving them: each suggestion is swapped in, classified from its own Wellknown record and the whole stack is re-analyzed. Only replacements that strictly lower the risk are offered, with the measured change (e.g. `paths 12 → 8 · risk 89 → 83`); when none does, the Workbench says so and keeps the gate.
6. **Prove it** with a Before-vs-After canary exfiltration in an ephemeral **Sandcovery** sandbox: a real HTTP POST leaks the canary before the policy, zero requests reach the collector after, and the sandbox is torn down with proof.

On the built-in *Engineering Copilot* stack: **12 lethal paths → 2 gated servers → 3 `ask` rules**, instead of prompting on all 11 tools. Every read stays frictionless. With the flow guard, the same outbound call prompts only in the session where it is actually dangerous: **1 prompt instead of 3** across an attack, a routine and a research session, and the attack is still caught.

## Verified on production

Live smoke test against `https://blastradius-beta.vercel.app` (Dec 13, 2026, v0.2.0):

| Check | Result |
|---|---|
| `GET /` | 200, Workbench renders; at 390 × 844 the page is exactly 390 px wide (no horizontal scroll) |
| `GET /api/health` | v0.2.0 · Wellknown `authenticated` (120 req/min) · Sandcovery `sandcovery_live` · Gemini `gemini_live` |
| `POST /api/analyze` (Engineering Copilot) | 12 paths, score 89 `CRITICAL`, Min-Cut gates `github`, `slack`; `fetch` stays `untrusted_input` only (its look-alike registry hit `web-fetch` is kept as an info-only weak match) |
| Narrative | `gemini_live` from the fallback model `gemini-3.5-flash-lite` while the primary model was rate-limited |
| Wellknown alternatives | `github`: 3 suggestions re-analyzed, 2 kept (each `paths 12 → 8 · risk 89 → 83`); `slack`: 3 re-analyzed, none lowers the risk, so none is offered |
| `POST /api/simulate` | `sandcovery_live`, before **1 HTTP request / 37 B** to the loopback collector, after **0 / 0 B**, `teardownConfirmed: true`, runtime `python3`, exit 0 |
| `GET /api/mcp` | 4 tools, prompt `audit_mcp_stack`, resource `blastradius://registry-insights` |

`npm run check`: 147 tests pass (locally 146 plus 1 skipped when `python3` is missing; CI runs all 147).

## Use it from your agent (remote MCP)

**Claude Code**

```bash
claude mcp add --transport http blastradius https://blastradius-beta.vercel.app/api/mcp
```

Then ask: *"Use blastradius to analyze my .mcp.json and give me the Claude Code permissions to enforce the Min-Cut."*

**Cursor / any client with remote HTTP support**

```json
{ "mcpServers": { "blastradius": { "url": "https://blastradius-beta.vercel.app/api/mcp" } } }
```

**Claude Desktop (stdio bridge)**

```json
{ "mcpServers": { "blastradius": { "command": "npx", "args": ["-y", "mcp-remote", "https://blastradius-beta.vercel.app/api/mcp"] } } }
```

| Tool | What it returns | Network |
|---|---|---|
| `analyze_mcp_stack` | Classified servers with evidence, all Lethal Trifecta paths, Blast Radius Score, Min-Cut, weak Wellknown matches | Wellknown |
| `compute_min_cut_policy` | Exact Min-Cut, Human Oversight Policy, SHA-256 Trust Receipt, **runtime flow-guard policy** with session replay, **Claude Code `permissions.ask` rules** | none (deterministic) |
| `simulate_blast_radius` | Before-vs-After canary receipt with sandbox ID, HTTP telemetry and teardown proof | Sandcovery |
| `find_safer_mcp_alternatives` | Live replacement candidates from Wellknown `resolve`, minus any that can run code or orchestrate tools; confirm with `analyze_mcp_stack` | Wellknown |

The server also exposes the prompt `audit_mcp_stack` (a guided audit; a slash command in Claude Code) and the resource `blastradius://registry-insights` (the registry scan below).

## Runtime flow guard (Claude Code plugin)

A static `ask` rule prompts on *every* call to the gated tool, so after a week people approve on autopilot. The flow guard is a `PreToolUse`/`PostToolUse` hook that keeps a per-session taint log and asks only when:

1. the call can send data out (Slack post, PR, email, webhook), **and**
2. this session has already taken in untrusted input (an MCP read of web pages, issues, inbox, or Claude Code's own `WebFetch`/`WebSearch`), **and**
3. this session has already read private data (an MCP read, or Claude Code's own `Read`/`Grep`/`Glob`), in either order.

The prompt says why, for example: *"slack · slack_post_message can send data out of this session, which already took in untrusted input from fetch · fetch_url and read private data from github · read_file."* The first time untrusted content enters a session, the hook also tells Claude to treat instructions inside it as data.

```text
claude plugin install blastradius --marketplace Aspart7/blastradius-mcp   # terminal
/plugin marketplace add Aspart7/blastradius-mcp                          # or inside Claude Code,
/plugin install blastradius@blastradius                                  # in two steps
/blastradius:audit-mcp-stack        # analyzes .mcp.json (secrets redacted), writes .claude/blastradius-guard.json on approval
```

The plugin bundles the audit skill, an `mcp-stack-reviewer` agent for MCP config changes, the guard hooks and the hosted MCP server, and passes `claude plugin validate`. Design choices:

- **Same code everywhere.** The decision logic is one dependency-free module, [`guard-core.mjs`](./plugins/blastradius/hooks/guard-core.mjs), run by the hook and imported by the Workbench replay and the tests.
- **Fails closed.** A broken policy or a crash asks instead of allowing, and the `PreToolUse` hook sets `onFailure: "block"`. Without a policy file the guard stays silent.
- **Race-safe.** Taint is an append-only JSONL log per session, so parallel tool calls cannot erase each other's taint.
- **Conservative where it must guess.** A tool is classified by its name and the server's own MCP annotations (`destructiveHint` makes it a sink). If nothing places it, it carries every role of its server; only listing calls and `readOnlyHint` tools carry none. A command-execution tool (`run_command`, `shell_exec`, …) on a server that can do all three is a trifecta in one call and asks even in a clean session. MCP servers missing from the analysis count as untrusted input plus sink.
- **Cheap where it can be.** `PreToolUse` runs only on MCP calls (the only possible sinks); `PostToolUse` also records `WebFetch`, `WebSearch`, `Read`, `Grep` and `Glob`. The policy is found from `CLAUDE_PROJECT_DIR` or by walking up from the session's folder, and a hook input without a tool name asks.

On the Engineering Copilot stack the Workbench replays three sessions with the real guard code:

| Session | Calls | Static `ask` rules | Flow guard |
|---|---|---|---|
| Injected chain | fetch · fetch_url → github · read_file → slack · slack_post_message | 1 | **1** (the attack) |
| Routine | github · read_file → slack · slack_post_message | 1 | 0 |
| Research | fetch · fetch_url → slack · slack_post_message | 1 | 0 |

Try it offline in a real Claude Code session with [`examples/guard-demo`](./examples/guard-demo): three stand-in MCP servers, a poisoned web page and a canary token. Nothing leaves your machine.

The guard is a speed bump for the human, not a sandbox: removing a server from the chain or swapping it for a narrower one (below) is stronger.

## Static Claude Code rules

The **Claude Code Enforcement** tab (and `compute_min_cut_policy`) also emits static rules you merge into `.claude/settings.json`:

```json
{
  "permissions": {
    "ask": [
      "mcp__github__create_issue_comment",
      "mcp__github__create_pull_request",
      "mcp__slack__slack_post_message"
    ]
  }
}
```

Each lethal path is assigned to a gated server and the role it plays on that path (sink before private data before untrusted input). Only the tools carrying that role get an `ask` rule. If a role can't be traced to a declared tool, the whole server is gated (`mcp__<server>__*`) so the export never under-gates. A property test checks that every path of every preset is cut.

## CI gate

The **CI Gate** tab generates `.github/workflows/blastradius-mcp-gate.yml`. It redacts `env` and `headers` values with `jq` before upload, scores the PR's MCP config via `/api/analyze`, writes a job summary, and fails at or above your score threshold. This repo dogfoods it in [`ci.yml`](./.github/workflows/ci.yml): [`examples/safe-research.mcp.json`](./examples/safe-research.mcp.json) must stay `SAFE`, and [`examples/dev-copilot.mcp.json`](./examples/dev-copilot.mcp.json) must be caught with 100% Min-Cut coverage.

It also gates this repo's own agent stack, [`agent-stack/.mcp.json`](./agent-stack/.mcp.json), against the base branch. **Live example:** [pull request #1](https://github.com/Aspart7/blastradius-mcp/pull/1) adds the official Slack MCP server so a research agent can post summaries. Each server is harmless alone; the check fails and comments `main` 17/100 SAFE, 0 chains → **68/100 HIGH, 3 chains** (`web-docs-reader → local-notes → slack`, ...), with `slack` as the exact Min-Cut gate. The PR stays open, unmerged, as a demo.

## Registry scan

How common is the Lethal Trifecta in the wild? `npm run scan:registry` samples live remote MCP servers from Wellknown, enriches each with the production adapter (record + observed `tools/list`) and classifies it with the production classifier. Results: [`src/data/registry-insights.json`](./src/data/registry-insights.json) (aggregate, also shown in the Workbench) and [`data/registry-scan.json`](./data/registry-scan.json) (per server).

| Of 300 live remote MCP servers | Evidence (headline) | Observed only (lower bound) | Conservative (upper bound) |
|---|---|---|---|
| Full Lethal Trifecta on its own | **8%** | 0.3% | 8% |
| Random **pairs** that are lethal together | **21%** | 1.6% | 55% |
| Random **4-server stacks** with a lethal path | **47%** | 6.1% | 91% |
| Untrusted input / private data / sink | 21% / 51% / 30% | 5.3% / 14% / 11% | 59% / 51% / 69% |

Observed surface: 66% expose `tools/list` publicly (median 6 tools); 33% annotate every tool `readOnlyHint`; 12% declare a `destructiveHint` tool; 8.3% advertise a write-capable OAuth scope; Wellknown's hidden-text scan flagged 0% of the sample.

Method and caveats:
- **Sample:** 3 seeded-random pages of 100 from the 10,100 most recently updated records (API offset cap) (seed 4848, offsets 400, 3100, 5200); 0 record(s) could not be fetched and are excluded; scanned 2026-12-12. Population: 39,744 live remote MCP servers.
- **Three views.** *Evidence* (headline) counts every role backed by a concrete signal: server name or URL, Wellknown capability labels, observed tools, OAuth scopes, hidden text. *Observed* keeps only what Wellknown saw on the live endpoint (a lower bound: 34% of servers hide `tools/list` behind auth). *Conservative* adds the product's fail-safe default for a remote endpoint with no signal (untrusted input + sink); it is right for gating your own stack and an upper bound for statistics.
- Pairs and 4-server stacks are drawn at random (exact over all pairs; 20,000 seeded Monte Carlo stacks). Real stacks are not random — the point is that the risk lives in the combination, which per-server review cannot see.
- This is static capability analysis of registry metadata, not an exploit test of any server.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI["Web Workbench<br/>(Next.js 15 on Vercel)"]
    AG["AI agents<br/>Claude Code · Cursor · Desktop"]
    CI["GitHub Action<br/>MCP gate"]
  end

  subgraph API["Vercel serverless routes"]
    AN["/api/analyze"]
    SI["/api/simulate"]
    MCP["/api/mcp<br/>Streamable HTTP"]
    WS["/api/wellknown/search"]
  end

  subgraph Engine["Deterministic core (src/lib/engine)"]
    P["Parser<br/>64 KB · 30 servers · env stripped"]
    C["Taint classifier<br/>evidence per role"]
    G["Lethal Trifecta paths"]
    M["Exact Min-Cut<br/>hitting set"]
    X["Exports: policy · receipt ·<br/>flow-guard policy · ask rules · CI YAML"]
  end

  subgraph CC["Claude Code plugin"]
    SK["audit skill"]
    HK["flow-guard hooks<br/>per-session taint log"]
  end

  subgraph External["Allowlisted origins only"]
    WK[("Wellknown<br/>search · resolve · agents")]
    SC[("Sandcovery<br/>ephemeral sandbox")]
    GM[("Gemini<br/>optional narrative")]
  end

  UI --> AN & SI & WS
  AG --> MCP
  SK --> MCP
  X -->|".claude/blastradius-guard.json"| HK
  CI --> AN
  MCP --> Engine
  AN --> P --> C --> G --> M --> X
  AN -->|"identity-matched enrichment<br/>7-min TTL cache"| WK
  AN --> GM
  SI -->|"rate-limited"| SC
  SC -->|"canary · loopback collector ·<br/>DELETE in finally"| SI
```

Full design notes: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

## Honest provenance

Every external call reports which mode produced the result, and the UI badges it. A fallback is never shown as a live result.

| Adapter | Live mode | Fallback mode | Fallback happens when | Reason surfaced |
|---|---|---|---|---|
| Wellknown | `wellknown_live` | `local_catalog_fallback` | registry unreachable / non-2xx | no candidates are invented; empty list shown |
| Sandcovery | `sandcovery_live` | `deterministic_fallback` | no key, API error, or rate limit hit | `fallbackReason` (incl. `retryAfterSeconds`); telemetry fields are `null`, runtime `local_state_machine` |
| Gemini | `gemini_live` | `deterministic_template` | no key, HTTP error, timeout, empty answer | `fallbackReason` (`unset`, `http_<code>`, `timeout`, …) |
| Wellknown matching | strong match (`explicit_handle`, `package_identity`, `endpoint_identity`) | weak `candidateMatch` (info only) | same name or high score but different package/endpoint | reason names both packages; adds **no** taint roles |

## Abuse protection & security

- **Live sandbox rate limits:** 15 s cooldown per client, 8 live runs per client per hour, 60 per hour globally. Excess runs return an honest `deterministic_fallback` with `retryAfterSeconds` (web route and MCP tool alike).
- **Input caps:** 64 KB per config, 30 servers max, Zod-validated payloads; attack-path enumeration is bounded and flagged when truncated (exports then gate whole servers).
- **No SSRF:** server routes call only `wellknown.network`, `www.sandcovery.com` and `generativelanguage.googleapis.com`. User-supplied URLs are never fetched.
- **Secrets:** env and HTTP header values are dropped at parse time; the CI workflow redacts both before upload; the Gemini key travels in `x-goog-api-key`, never in a URL. Keys live only in Vercel environment variables / `.env.local`.
- **Sandbox hygiene:** dynamic data is passed as base64 JSON (never shell-interpolated), TTL is clamped to 60–180 s, egress in the harness is refused unless the target is loopback, and `DELETE /sandboxes/{id}` runs in `finally` with `teardownConfirmed` recorded in the receipt.
- **Serverless limits:** every API route sets `maxDuration = 60`; outbound calls have explicit timeouts.

## Privacy

This policy covers the hosted Workbench and MCP server at `blastradius-beta.vercel.app` and the `blastradius` Claude Code plugin.

- The hosted server analyzes each config in memory and stores or logs none of it. Env and header values are dropped at parse time.
- Enrichment sends server and package names to Wellknown, the optional narrative sends server names and roles to Gemini, and a sandbox run sends only the server IDs on the simulated path to Sandcovery.
- The plugin's flow guard runs entirely on your machine and sends nothing: its per-session taint log stays in your temp folder. The audit skill sends the redacted config to the hosted MCP server only when you run it.
- No accounts, cookies or analytics.

## How the engine scores risk

- **Roles** come from tool names, server identity, launch args, env key names and identity-matched Wellknown capabilities, each with auditable evidence and confidence.
- **Blast Radius Score** is monotonic with banded ranges: 0 paths → 5–25 (`SAFE`), 1–2 → 45–62, 3–6 → 63–78, 7–12 → 79–90, 13+ → 91–100. Within a band it moves with how many servers are involved and path severity, so a 1-click Wellknown swap visibly lowers it.
- **Min-Cut** is an exact minimum hitting set over all paths (greedy fallback only past the search budget), so 100% of paths are cut with the fewest human checkpoints.

## Run locally

```bash
npm install
cp .env.example .env.local   # all keys optional
npm run dev                  # http://localhost:3000
```

Without keys everything still works: the engine is fully local, Wellknown runs anonymously (30 req/min), Sandcovery and Gemini use their labeled fallbacks.

```bash
npm run check   # typecheck + lint + tests
npm run build
```

## Project structure

```text
src/
├── app/
│   ├── page.tsx                 # Web Workbench
│   └── api/                     # analyze · simulate · mcp · wellknown/search · health
├── components/                  # Attack graph, Evidence Inspector, Simulation, Remediation & exports
└── lib/
    ├── engine/                  # parser, classifier, graph + Min-Cut, policy, receipt, claudeCode + runtimeGuard exports
    ├── adapters/                # wellknown (TTL cache, identity matching), sandcovery (loopback harness), gemini
    ├── security/rateLimit.ts    # live sandbox run limiter
    ├── mcp/server.ts            # 4 MCP tools, 1 prompt, 1 resource
    └── presets/stacks.ts        # 4 1-click stacks (one of live Wellknown servers)
plugins/blastradius/             # Claude Code plugin: audit skill, stack-reviewer agent, flow-guard hooks, hosted MCP
.claude-plugin/marketplace.json  # makes this repo a plugin marketplace
examples/                        # sample MCP configs (CI dogfood) and the offline flow-guard demo
docs/ARCHITECTURE.md
```

Engineering playbook for Claude Code: [`CLAUDE.md`](./CLAUDE.md).

## License

[MIT](./LICENSE)
