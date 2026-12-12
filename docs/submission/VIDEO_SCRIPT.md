# BlastRadius — demo video script (target 3:50, hard window 3:30–4:15)

**Как записывать (коротко):**
1. Сначала запиши **только экран** по таблице ниже, без голоса. Ошибся — просто повтори действие, лишнее вырежешь.
2. Потом запиши **голос** отдельно, читая текст из колонки «Voiceover» (английский, спокойный темп ≈ 140 слов/мин).
3. Склей: длинные ожидания (анализ ~10 с, песочница ~9 с) вырезай или ускоряй ×4 — в кадре должна быть только суть.
4. Перед записью: открой https://blastradius-beta.vercel.app, нажми все три пресета (прогрев кеша Wellknown), закрой лишние вкладки, масштаб браузера 110–125 %, окно 1920×1080.
5. Живой запуск песочницы: максимум 8 в час с одного IP и пауза 15 с между запусками — не трать их на репетиции, репетируй на «Simulate Human Override» (он локальный).
6. Вторая вкладка заранее: https://wellknown.network/agents/blastradius. Третья: терминал с Claude Code в папке, где лежит `examples/dev-copilot.mcp.json` как `.mcp.json`.

---

| Time | Screen | Voiceover |
|---|---|---|
| 0:00–0:20 | Title card (cover image), then the Workbench loading | Every MCP server you install passes its own security review. A web fetcher: fine. A filesystem server: fine. A Slack bot: fine. Put all three in one agent, and a single sentence hidden in a web page can make it read your secrets and post them to Slack. That's the Lethal Trifecta, and nobody checks for it — because it only exists in combination. |
| 0:20–0:35 | Click **Engineering Copilot Stack**. KPI row animates: 89 CRITICAL, 12 chains | This is BlastRadius. I load a completely ordinary developer stack: fetch, filesystem, GitHub, Slack. Twelve lethal attack chains. Score 89, critical. |
| 0:35–1:00 | Hover the attack graph; click **fetch** node, then **slack** node → Evidence Inspector | Each server gets roles — untrusted input, private data, exfiltration sink — and every role comes with evidence you can audit: tool names, launch args, env key names, and facts from the Wellknown registry. Here fetch is only untrusted input. Its closest registry hit is a different package, so BlastRadius shows it as a weak match and refuses to borrow its capabilities. No invented risk. |
| 1:00–1:25 | Click **After Min-Cut Policy** toggle: chains turn dashed; point at "2 gates", footer "3 of 11 tools ask · 73% fewer prompts" | Asking a human before every tool call doesn't work — people click Allow on autopilot. So BlastRadius solves an exact minimum cut: the smallest set of human checkpoints that breaks every chain. Two servers. In practice, three tool calls out of eleven. Every read stays frictionless. |
| 1:25–2:05 | Click **Run Live Canary Exploit (Sandcovery)**. Cut the wait. Show BEFORE (red, EXFILTRATED) vs AFTER (green, 0 bytes). Expand **Sandbox Network Telemetry**; point at sandbox ID and `teardownConfirmed: true` | Now let's prove it. BlastRadius spins up an ephemeral Sandcovery sandbox, plants a one-time canary secret, and replays a three-server chain — fetch, GitHub, Slack — with a real HTTP collector inside the sandbox. Before the policy: one POST, thirty-seven bytes, the canary is gone. After the policy, the agent can still read — but the same Slack rule Claude Code enforces pauses the post. Zero requests, zero bytes. Then the sandbox is destroyed, and the receipt records the teardown. |
| 2:05–2:25 | Human Decision Gate: click **Deny & Contain**, then show Alert Fatigue meter | The gate is a real human decision — deny on timeout by default — and it's the only prompt the human sees for this chain. |
| 2:25–2:55 | Remediation → **Claude Code Enforcement** tab: show the 3 `ask` rules → Copy. Switch to terminal: `.claude/settings.json` pasted; Claude Code asks before `slack_post_message` | And this isn't just a report. One click exports the cut as Claude Code permission rules. Drop them into settings.json, and Claude Code itself now stops and asks before exactly those three actions — and nothing else. |
| 2:55–3:20 | Wellknown search: type `slack`, **Add to Stack** → node with WK badge → Evidence Inspector: observed OAuth scopes `slack:read slack:write`, auth-boundary note. Then **Swap into Stack** on a safer alternative → score drops | BlastRadius uses Wellknown as a source of truth, not just a search box: live status, the tools it actually observed on the server, the OAuth scopes the endpoint advertises, even its scan for hidden text in tool descriptions. And it recommends safer live replacements — one click, re-scored. |
| 3:20–3:35 | Slide with registry stats (from the deck) | We ran the same engine over three hundred live MCP servers from the registry. Only eight percent are a full trifecta on their own. But put four random servers together, and almost half the stacks contain a lethal path. That's the gap single-server scanners miss. |
| 3:35–3:50 | Terminal: `claude mcp add --transport http blastradius https://blastradius-beta.vercel.app/api/mcp`; then Wellknown page of BlastRadius: live, verified | BlastRadius is also a remote MCP server — any agent can check its own stack before it acts — and it's listed and verified on Wellknown. The CI gate fails pull requests that add a lethal combination. |
| 3:50–4:00 | Closing card: URLs | BlastRadius. Find the chain, cut it with the fewest human decisions, and prove the cut works. |

---

## If Claude Code has no real Slack/GitHub MCP configured
The permission prompt needs the gated tool to exist in Claude Code. If you don't want to connect real Slack/GitHub tokens, show instead: `.claude/settings.json` with the three `ask` rules, then the BlastRadius MCP call inside Claude Code ("analyze my .mcp.json and give me the Claude Code permissions") returning the same three rules. Say "Claude Code will ask before exactly these three actions" (true by Claude Code's precedence: ask rules beat allow rules).

## Words to avoid on camera
- Don't say "guaranteed" or "fully secure": we cut the paths BlastRadius can see from the config and registry.
- Don't call fallback runs live. If a run shows `deterministic_fallback` (rate limit), re-record that segment after 15 s.

## Shot checklist
- [ ] Badge row shows Wellknown authenticated · Sandcovery ready · Gemini live
- [ ] Sandbox ID visible and readable for ≥ 1 s
- [ ] "0 BYTES LEAKED" visible
- [ ] Claude Code permission prompt captured on `slack_post_message`
- [ ] Wellknown record page shows **verified**
