# lablab.ai submission — copy-paste texts

Form limits: title 5–50 characters, short description up to 255, long description 600–2000 characters and at least 100 words. Check with `node scripts/check-submission.mjs`.

## Project title
BlastRadius: Min-Cut Guard for Multi-MCP Agents

## Short description
Individually safe MCP servers combine into data-exfiltration chains. BlastRadius maps every cross-server Lethal Trifecta, cuts them with the fewest human approvals, and enforces the cut in Claude Code, asking only when a session turns dangerous.

## Long description
Agents now run many MCP servers at once. Each one passes review alone: a web fetcher, a filesystem server, a Slack bot. Together they form the Lethal Trifecta: untrusted input, private data and an exfiltration sink. One injected sentence in a web page can make the agent read secrets and post them out. Single-server scanners cannot see this, and approving every tool call ends in alert fatigue.

BlastRadius ingests any mcp.json or Claude config, strips secrets at parse time, and enriches each server from Wellknown only when the record is provably the same server, using what Wellknown observed live: the real tools/list with annotations, OAuth scopes and a hidden-text scan. It finds every cross-server attack path and computes the exact Min-Cut, the fewest human checkpoints that sever 100% of paths. For platform/security teams: 2 server-disjoint chains prove the cut minimal; live PR #1 shows CI blocking a leak.

The cut is enforced where the agent runs. A Claude Code plugin ships a flow guard: hooks keep a per-session taint log and ask a human only when a call can send data out and the session already holds untrusted input and private data, naming the calls that brought them in. On the reference stack it prompts once instead of three times across three sessions and still catches the attack. It fails closed. The same cut exports as Claude Code ask rules, a hashed trust receipt or a CI gate.

Sandcovery proves it: an ephemeral sandbox replays a three-server chain with a canary and a real loopback collector. 37 bytes leak before the policy, 0 after, and the teardown is recorded. Safer servers suggested by Wellknown are swapped in and re-analyzed, and only those that really lower the risk are offered.

Across 300 live remote MCP servers sampled from Wellknown, 8% are a trifecta alone, but 21% of random pairs and 47% of random 4-server stacks are lethal: the risk lives in the combination. Every adapter labels live and fallback results, and a fallback is never shown as live.

## Links
- Live demo: https://blastradius-beta.vercel.app
- Remote MCP: https://blastradius-beta.vercel.app/api/mcp
- Repository: https://github.com/Aspart7/blastradius-mcp
- Wellknown record: https://wellknown.network/agents/blastradius
- Live CI gate demo (PR blocked by the gate, 17 SAFE → 68 HIGH): https://github.com/Aspart7/blastradius-mcp/pull/1
- Claude Code plugin (terminal): `claude plugin install blastradius --marketplace Aspart7/blastradius-mcp`
- Claude Code plugin (inside Claude Code): `/plugin marketplace add Aspart7/blastradius-mcp`, then `/plugin install blastradius@blastradius`

## Track & bounties
Track 02 — Tools & Toolkits for AI Agents · Wellknown · Sandcovery · Human+Tech Week (Area 04: Human+AI Collaboration & Trust)

## Technologies / tags
Wellknown, Sandcovery, Claude Code, Model Context Protocol, Next.js 15, TypeScript, Vercel, Gemini, Zod, Vitest

## Sponsor-specific notes (for judges)
- **Wellknown:** search, resolve, agents and agents/{id}/tools endpoints; identity-based matching; observed tools, annotations (`readOnlyHint`, `destructiveHint`), OAuth scopes and hidden text as classification evidence; every `resolve` suggestion is re-analyzed in the user's stack and offered only if it lowers the risk; TTL cache; BlastRadius submitted, claimed via `.well-known` proof and verified; registry-wide scan; a built-in "Live Cloud Stack" of three live remote servers from the registry (You.com, a Notion pack, Ray notifications), each matched by endpoint, forms a cross-server trifecta that one gate on the Ray sink cuts.
- **Sandcovery:** REST API (create → exec → DELETE in `finally`), base64-only payloads, TTL clamp 60–180 s, real HTTP telemetry inside the sandbox (node or python3), teardown recorded in the receipt, per-IP and global rate limits with honest fallback.
- **Human+Tech (Area 04):** minimum human decisions instead of approve-everything; the flow guard asks only at the moment a session becomes dangerous and explains which calls made it so (1 prompt instead of 3 on the reference sessions, attack still caught); built-in `Read` of a secret counts too; the model is told when untrusted content enters; deny-on-timeout gate; a what-if "human override" replay shows exactly what the human is protecting; enforcement lives in the agent's own permission system. 149 tests and CI on every push.
