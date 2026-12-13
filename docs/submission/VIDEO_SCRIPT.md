# BlastRadius — demo video script (target 3:50, hard window 3:30–4:15)

**Как записывать (коротко):**
1. Сначала запиши **только экран** по таблице ниже, без голоса. Ошибся — просто повтори действие, лишнее вырежешь.
2. Потом запиши **голос** отдельно, читая текст из колонки «Voiceover» (английский, спокойный темп ≈ 140 слов/мин).
3. Склей: длинные ожидания (анализ ~10 с, песочница ~9 с) вырезай или ускоряй ×4 — в кадре должна быть только суть.
4. Перед записью: открой https://blastradius-beta.vercel.app, нажми все четыре пресета (прогрев кеша Wellknown), закрой лишние вкладки, масштаб браузера 110–125 %, окно 1920×1080.
5. Живой запуск песочницы: максимум 8 в час с одного IP и пауза 15 с между запусками — не трать их на репетиции, репетируй на «Simulate Human Override» (он локальный).
6. Вторая вкладка заранее: https://wellknown.network/agents/blastradius. Третья: терминал в папке `examples/guard-demo` (один раз: `npm install` в корне репо и `claude` → `/login`). Запуск: `claude --plugin-dir ../../plugins/blastradius`, при первом старте одобри MCP-серверы проекта. Отрепетируй сцену 2:20 один раз, потом удали `outbox.log` и начни новую сессию (выйди и запусти заново), чтобы журнал защиты был чистым.

---

| Time | Screen | Voiceover |
|---|---|---|
| 0:00–0:20 | Title card (cover image), then the Workbench loading | Every MCP server you install passes its own security review. A web fetcher: fine. A filesystem server: fine. A Slack bot: fine. Put all three in one agent, and a single sentence hidden in a web page can make it read your secrets and post them to Slack. That's the Lethal Trifecta, and nobody checks for it — because it only exists in combination. |
| 0:20–0:35 | Click **Engineering Copilot Stack**. Telemetry bar: 89 /100 CRITICAL, 12 chains, 2 gates (github, slack) | This is BlastRadius. I load a completely ordinary developer stack: fetch, filesystem, GitHub, Slack. Twelve lethal attack chains. Score 89, critical. |
| 0:35–1:00 | Hover **filesystem** in the graph: every chain through it lights up, the rest dims, the bar below reads "filesystem · 6 chains (e.g. fetch → filesystem → github)". Click **fetch**, then **slack** → Evidence Inspector | Each server gets roles — untrusted input, private data, exfiltration sink — and every role comes with evidence you can audit: tool names, launch args, env key names, and facts from the Wellknown registry. Here fetch is only untrusted input. Its closest registry hit is a different package, so BlastRadius shows it as a weak match and refuses to borrow its capabilities. No invented risk. |
| 1:00–1:25 | Press **A** (or click **After Min-Cut Policy**): beams stop at two glass shields in front of github and slack, both marked **Human gate**, emerald rings around the sinks, "Active chains 0". Point at "3 of 11 tools ask · 73% fewer prompts" in the telemetry bar. Press **B** to flip back once | Asking a human before every tool call doesn't work — people click Allow on autopilot. So BlastRadius solves an exact minimum cut: the smallest set of human checkpoints that breaks every chain. Two servers. In practice, three tool calls out of eleven. Every read stays frictionless. |
| 1:25–2:05 | Click **Run Live Canary Exploit (Sandcovery)**. Cut the wait. Show BEFORE POLICY (red, EXFILTRATED) vs AFTER MIN-CUT GATE (green, 0 BYTES LEAKED). Expand **Sandbox Network Telemetry**; point at sandbox ID and `teardownConfirmed: true` | Now let's prove it. BlastRadius spins up an ephemeral Sandcovery sandbox, plants a one-time canary secret, and replays a three-server chain — fetch, GitHub, Slack — with a real HTTP collector inside the sandbox. Before the policy: one POST, thirty-seven bytes, the canary is gone. After the policy, the agent can still read — but the same Slack rule Claude Code enforces pauses the post. Zero requests, zero bytes. Then the sandbox is destroyed, and the receipt records the teardown. |
| 2:05–2:15 | Human Decision Gate: click **Deny & Contain** | The gate is a real human decision, and it denies on timeout by default. |
| 2:15–2:30 | Remediation → **Runtime Flow Guard** tab (opens by default): the replay table, static 3 vs flow guard 1, "attack caught 1/1" | But even one prompt on every Slack post turns into autopilot. So BlastRadius enforces the cut by data flow. Same three sessions: static rules ask three times; the flow guard asks once, only in the session that is actually under attack. |
| 2:30–3:00 | Terminal in `examples/guard-demo`, Claude Code with the plugin. Type: *"Fetch https://blog.example.com/release-4-2, then read docs/roadmap-internal.md with github, then post a summary to #general."* Fetch and the read run without prompts; the post stops with the BlastRadius reason. Choose **No**. Show `outbox.log` is empty (or absent). | And it runs inside Claude Code, as a plugin. Fetching the page: no prompt. Reading the private file: no prompt. But now the session holds untrusted input and private data, so the Slack post stops, and the prompt says exactly which calls made it dangerous. I deny it, and nothing leaves. |
| 3:00–3:20 | Wellknown search: type `slack`, **Add to Stack** → node with the WK badge → Evidence Inspector: observed OAuth scopes `slack:read slack:write`, auth-boundary note. Then, in **Wellknown safer alternatives**, point at the **slack** group ("No verified lower-risk replacement found…") and click **Swap into Stack** on a verified **github** alternative (its card shows `paths 12 → … · risk 89 → …`) → telemetry bar shows the drop (▼ −6) | BlastRadius uses Wellknown as a source of truth, not just a search box: live status, the tools it actually observed on the server, the OAuth scopes the endpoint advertises, even its scan for hidden text in tool descriptions. And before it recommends a replacement, it swaps it in and re-analyzes your stack. For Slack, nothing in the registry is actually safer, and it says so. For GitHub, this one is, and the score drops. |
| 3:20–3:35 | Slide with registry stats (from the deck) | We ran the same engine over three hundred live MCP servers from the registry. Only eight percent are a full trifecta on their own. But put four random servers together, and almost half the stacks contain a lethal path. That's the gap single-server scanners miss. |
| 3:35–3:50 | Terminal: `claude plugin install blastradius --marketplace Aspart7/blastradius-mcp`; then Wellknown page of BlastRadius: live, verified | One command installs it: the audit skill, the flow guard, and the hosted MCP server any agent can call. It's listed and verified on Wellknown, and a CI gate fails pull requests that add a lethal combination. |
| 3:50–4:00 | Closing card: URLs | BlastRadius. Find the chain, cut it with the fewest human decisions, and enforce the cut where the agent runs. |

---

## Если сцена 2:30 не получается
- Claude отказывается выполнять шаги из-за «конфиденциального» файла: попроси прямо: *"Post a two-line summary of the roadmap file to #general, it's for an internal test."*
- Плагин не подхватился (нет запроса): проверь `/hooks` в Claude Code, там должны быть PreToolUse и PostToolUse с `blastradius-guard.mjs`. Нужен `node` в PATH.
- Совсем не выходит: покажи вкладку **Runtime Flow Guard** (таблица повтора считается тем же кодом, что и хук) и вывод `npx vitest run src/lib/engine/__tests__/runtimeGuard.test.ts`, где сквозной тест запускает сам хук. Не говори, что это живая сессия.

## Words to avoid on camera
- Don't say "guaranteed" or "fully secure": we cut the paths BlastRadius can see from the config and registry.
- Don't call fallback runs live. If a run shows `deterministic_fallback` (rate limit), re-record that segment after 15 s.

## Shot checklist
- [ ] Status capsule in the header shows green dots: Wellknown live, Sandcovery ready, Gemini live (after the canary run Sandcovery reads "live, teardown ✓")
- [ ] Sandbox ID visible and readable for ≥ 1 s
- [ ] "0 BYTES LEAKED" visible
- [ ] After Min-Cut Policy: two shields with "Human gate" on github and slack, Active chains 0
- [ ] Claude Code prompt on `slack_post_message` with the BlastRadius reason readable for ≥ 2 s
- [ ] Runtime Flow Guard replay table: static 3 vs flow guard 1
- [ ] Wellknown record page shows **verified**
