# lablab.ai submission — copy-paste texts

## Project title
BlastRadius — Min-Cut Human Oversight for Multi-MCP Agent Stacks

## Short description (≤ 255 chars)
Individually safe MCP servers combine into data-exfiltration chains. BlastRadius maps every cross-server Lethal Trifecta, cuts them with the fewest human approvals, and enforces the cut in Claude Code, asking only when a session turns dangerous.

## Long description
**Problem.** Agents now run with many MCP servers at once. Each server passes review on its own — a web fetcher, a filesystem server, a Slack bot — but together they form the *Lethal Trifecta*: untrusted input → private data → an exfiltration sink. One injected sentence in a web page or GitHub issue can make the agent read secrets and post them out. Single-server scanners can't see this, and "ask before every tool call" collapses into alert fatigue.

**What BlastRadius does.**
1. **Ingest** any `mcp.json` / `.mcp.json` / `claude_desktop_config.json` (env values are stripped at parse time).
2. **Enrich from Wellknown** — but only when the registry record is provably the same server (same npm package or endpoint). It uses what Wellknown *observed* on the live server: the real `tools/list` with annotations, advertised OAuth scopes, the hidden-text (tool-poisoning) scan, liveness.
3. **Analyze** every cross-server attack path and compute the **exact Min-Cut**: the smallest set of human checkpoints that severs 100% of paths.
4. **Enforce at runtime** with the **flow guard**, a Claude Code plugin hook that keeps a per-session taint log and asks a human only when a call can send data out *and* the session already holds untrusted input and private data. The prompt names the calls that brought them in. On the reference stack it prompts once instead of three times across an attack, a routine and a research session, and still catches the attack. It fails closed. The same cut also exports as static Claude Code `permissions.ask` rules (12 lethal paths → 3 rules out of 11 tools), a human-oversight policy, a SHA-256 trust receipt, or a GitHub Action that fails risky PRs.
5. **Prove** with **Sandcovery**: an ephemeral sandbox replays a three-server chain (fetch → GitHub → Slack) with a one-time canary and a real loopback HTTP collector — 1 request / 37 bytes leak before the policy, 0 after, gated by the very rule exported to Claude Code — and the sandbox is torn down with proof in the receipt.
6. **Recommend** safer live replacements via Wellknown `resolve`, re-scored in one click.

**Everywhere.** Web Workbench on Vercel; a hosted remote MCP server with 4 tools, an audit prompt and a registry resource; a **Claude Code plugin** (`/plugin install blastradius --marketplace Aspart7/blastradius-mcp`) bundling an audit skill, an MCP-config reviewer agent, the flow-guard hooks and the hosted server; and a CI gate. An offline demo (`examples/guard-demo`) shows the guard stopping a poisoned-page chain in a real Claude Code session. BlastRadius is itself registered and ownership-verified on Wellknown.

**Registry evidence.** Running the same engine over 300 live remote MCP servers sampled from Wellknown (population 39,744): only 8% are a full trifecta on their own, but 21% of random server pairs and 47% of random 4-server stacks contain a lethal path — the risk lives in the combination. Even counting only what Wellknown observed live (no inference), 6% of 4-server stacks are lethal.

**Honest by design.** Every adapter reports its provenance (`wellknown_live` / `local_catalog_fallback`, `sandcovery_live` / `deterministic_fallback`, `gemini_live` / `deterministic_template`); a fallback is never shown as live. Live sandbox runs are rate-limited; only allowlisted origins are called (no SSRF); 115+ tests and CI on every push.

## Links
- Live demo: https://blastradius-beta.vercel.app
- Remote MCP: https://blastradius-beta.vercel.app/api/mcp
- Repository: https://github.com/Aspart7/blastradius-mcp
- Wellknown record: https://wellknown.network/agents/blastradius

## Track & bounties
Track 02 — Tools & Toolkits for AI Agents · Wellknown · Sandcovery · Human+Tech Week (Area 04: Human+AI Collaboration & Trust)

## Technologies / tags
Wellknown, Sandcovery, Claude Code, Model Context Protocol, Next.js 15, TypeScript, Vercel, Gemini, Zod, Vitest

## Sponsor-specific notes (for judges)
- **Wellknown:** search, resolve, agents and agents/{id}/tools endpoints; identity-based matching; observed tools/scopes/hidden-text as classification evidence; TTL cache; BlastRadius submitted, claimed via `.well-known` proof and verified; registry-wide scan.
- **Sandcovery:** REST API (create → exec → DELETE in `finally`), base64-only payloads, TTL clamp 60–180 s, real HTTP telemetry inside the sandbox (node or python3), teardown recorded in the receipt, per-IP and global rate limits with honest fallback.
- **Human+Tech (Area 04):** minimum human decisions instead of approve-everything; the flow guard asks only at the moment a session becomes dangerous and explains which calls made it so (1 prompt instead of 3 on the reference sessions, attack still caught); the model is told when untrusted content enters; deny-on-timeout gate; a what-if "human override" replay shows exactly what the human is protecting; enforcement lives in the agent's own permission system.
