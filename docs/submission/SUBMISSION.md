# lablab.ai submission — copy-paste texts

## Project title
BlastRadius — Min-Cut Human Oversight for Multi-MCP Agent Stacks

## Short description (≤ 255 chars)
Individually safe MCP servers combine into data-exfiltration chains. BlastRadius maps every cross-server Lethal Trifecta, cuts all of them with the fewest human approvals, enforces the cut in Claude Code, and proves it in a live sandbox.

## Long description
**Problem.** Agents now run with many MCP servers at once. Each server passes review on its own — a web fetcher, a filesystem server, a Slack bot — but together they form the *Lethal Trifecta*: untrusted input → private data → an exfiltration sink. One injected sentence in a web page or GitHub issue can make the agent read secrets and post them out. Single-server scanners can't see this, and "ask before every tool call" collapses into alert fatigue.

**What BlastRadius does.**
1. **Ingest** any `mcp.json` / `.mcp.json` / `claude_desktop_config.json` (env values are stripped at parse time).
2. **Enrich from Wellknown** — but only when the registry record is provably the same server (same npm package or endpoint). It uses what Wellknown *observed* on the live server: the real `tools/list` with annotations, advertised OAuth scopes, the hidden-text (tool-poisoning) scan, liveness.
3. **Analyze** every cross-server attack path and compute the **exact Min-Cut**: the smallest set of human checkpoints that severs 100% of paths.
4. **Enforce**: export the cut as Claude Code `permissions.ask` rules (reference stack: 12 lethal paths → 3 rules out of 11 tools, 73% fewer prompts, reads stay frictionless), a human-oversight policy, a SHA-256 trust receipt, or a GitHub Action that fails risky PRs.
5. **Prove** with **Sandcovery**: an ephemeral sandbox replays a three-server chain (fetch → GitHub → Slack) with a one-time canary and a real loopback HTTP collector — 1 request / 37 bytes leak before the policy, 0 after, gated by the very rule exported to Claude Code — and the sandbox is torn down with proof in the receipt.
6. **Recommend** safer live replacements via Wellknown `resolve`, re-scored in one click.

**Everywhere.** Web Workbench on Vercel, a hosted remote MCP server (`claude mcp add --transport http blastradius https://blastradius-beta.vercel.app/api/mcp`) with 4 tools, and a CI gate. BlastRadius is itself registered and ownership-verified on Wellknown.

**Registry evidence.** Running the same engine over 300 live remote MCP servers sampled from Wellknown (population 39,744): only 8% are a full trifecta on their own, but 21% of random server pairs and 47% of random 4-server stacks contain a lethal path — the risk lives in the combination. Even counting only what Wellknown observed live (no inference), 6% of 4-server stacks are lethal.

**Honest by design.** Every adapter reports its provenance (`wellknown_live` / `local_catalog_fallback`, `sandcovery_live` / `deterministic_fallback`, `gemini_live` / `deterministic_template`); a fallback is never shown as live. Live sandbox runs are rate-limited; only allowlisted origins are called (no SSRF); 100+ tests and CI on every push.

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
- **Human+Tech (Area 04):** minimum human decisions instead of approve-everything; deny-on-timeout gate; alert-fatigue metric at tool level; a what-if "human override" replay shows exactly what the human is protecting; enforcement lives in the agent's own permission system.
