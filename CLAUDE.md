# CLAUDE.md — BlastRadius Engineering Playbook

You are collaborating on **BlastRadius** for the **Agent Stack 48** hackathon (`Dec 11–13, 2026`).
Read `docs/ARCHITECTURE.md` before making structural changes.

---

## 1. Mission & Positioning

**BlastRadius** is a **Compositional Multi-MCP Attack Simulator & Min-Cut Human Oversight Engine**.

Single-server MCP preflight/consent tools miss the real-world failure mode: **individually benign MCP servers become catastrophic when combined in one agent stack** (the **Lethal Trifecta**: `Untrusted Input -> Private Data -> External Exfiltration Sink`).

BlastRadius solves this end-to-end:
1. **Ingest** any `mcp.json` / `claude_desktop_config.json`, a Wellknown handle lookup, or one of 4 built-in 1-click presets (one built from live Wellknown servers).
2. **Enrich** servers via **Wellknown API** (`declared`, `derived`, `observed` facts + liveness + verification).
3. **Analyze** cross-server compositional attack paths (`Untrusted Input -> Private Data -> Exfiltration Sink`) and compute the **Min-Cut** set of minimal human-approval checkpoints (preventing alert fatigue while cutting 100% of lethal paths).
4. **Recommend** safer, lower-blast-radius replacement servers via Wellknown `POST /api/v1/resolve`.
5. **Prove (Before vs After)** with ephemeral **Sandcovery** canary-token exfiltration simulations (showing a canary leaking before the Min-Cut policy and blocked after, with explicit sandbox teardown proof).
6. **Expose Everywhere** via both a **Hosted Remote MCP Server** (`/api/mcp`, Streamable HTTP) and an interactive **Next.js 15 Web Workbench** on Vercel.

**Target Tracks & Prizes:**
- Primary: `Track 02 — Tools & Toolkits for AI Agents`
- Sponsor Bounties: **Wellknown**, **Sandcovery**, **Human+Tech Week (Area 04: Human+AI Collaboration & Trust)**

---

## 2. Non-Negotiable Rules

1. **100% Fresh Code:** Every line of code must be authored from scratch during the 48-hour window. Never copy code from previous repositories.
2. **Evenly-Spaced Atomic Commits:** Commit after each cohesive vertical slice (`feat(engine): ...`, `feat(wellknown): ...`, `feat(sandcovery): ...`, `feat(mcp): ...`, `feat(ui): ...`). Never dump the whole project in one late commit.
3. **Zero Secrets:** Never hardcode, log, or commit API keys, tokens, or `.env.local`. Only `.env.example` belongs in git.
4. **Honest Provenance (No Faking Live Calls):** Every external adapter MUST return an explicit provenance mode (`wellknown_live` vs `local_catalog_fallback`, `sandcovery_live` vs `deterministic_fallback`, `gemini_live` vs `deterministic_template`). Never display fallback results as live API or live sandbox runs.
5. **Internal Hard Stop:** **Sunday, Dec 13, 2026 at 19:30 Astana (14:30 UTC)** — 30+ minutes before the earliest possible submission cutoff (`15:00 UTC`).

---

## 3. Repository Map

```text
src/
├── app/
│   ├── layout.tsx                  # Root layout & typography
│   ├── page.tsx                    # BlastRadius Web Workbench entry
│   └── api/
│       ├── health/route.ts         # Runtime status & configured adapter capabilities
│       ├── analyze/route.ts        # [M2] Parse + Wellknown enrich + Lethal Trifecta + Min-Cut
│       ├── simulate/route.ts       # [M2] Before/After canary simulation (Sandcovery / fallback)
│       └── mcp/route.ts            # [M3] Hosted remote MCP server (Streamable HTTP)
├── lib/
│   ├── config/env.ts               # Safe typed env reader (zero secret leakage)
│   ├── presets/stacks.ts           # 4 built-in 1-click MCP stack presets (incl. live Wellknown servers)
│   ├── engine/
│   │   ├── types.ts                # Core domain types & Zod schemas
│   │   ├── parser.ts               # mcp.json / claude_desktop_config.json parser
│   │   ├── classifier.ts           # Capability & taint classifier (Untrusted / Private / Sink)
│   │   ├── graph.ts                # Lethal Trifecta path enumeration & Min-Cut solver
│   │   └── policy.ts               # Exportable human-oversight policy & consent receipt builder
│   └── adapters/
│       ├── wellknown.ts            # Wellknown REST client (search / resolve / getAgent)
│       ├── sandcovery.ts           # Sandcovery canary exfil runner + deterministic fallback
│       └── gemini.ts               # Optional Gemini narrative explainer + template fallback
docs/
└── ARCHITECTURE.md                 # Full system architecture, data model, and API contracts
```

---

## 4. Verified External API Contracts

### Wellknown (`https://wellknown.network`)
Works **anonymously right now** (`30 req/min`); adding `WELLKNOWN_API_KEY` (`wk_live_...`) via `Authorization: Bearer <key>` upgrades to `120 req/min`.
- `GET /api/v1/search?q=<query>&limit=<n>` -> `{ results: [{ id, handle, name, kind, summary, protocols, categories, status, statusReason, claimVerified, primaryEndpointUrl, capabilities, packageFacts, score, signals }] }`
- `POST /api/v1/resolve` with `{ need, protocols: ["mcp"], requireLive: true, limit }` -> `{ candidates, recommendation, total, tookMs }`
- `GET /api/v1/agents/{handle}` -> `{ id, handle, declared, derived, observed, verification }` (uses `declared.tools`, `observed.tools`, `observed.toolSurface`, `derived.capabilities`, `observed.status`).

### Sandcovery (`https://www.sandcovery.com/api/v1`)
Requires `SANDCOVERY_API_KEY` (`ak_...` or `sand_...`). Before the key is set in `.env.local`, use `deterministic_fallback`.
> **Important Node 22 Compatibility Note:** `@sandcovery/sdk@0.44.0` uses Node 24+ `await using` syntax and throws `SyntaxError` on Node 22. Therefore `src/lib/adapters/sandcovery.ts` calls the exact official Sandcovery REST API (`POST /api/v1/sandboxes`, `POST /api/v1/sandboxes/{id}/exec`, `DELETE /api/v1/sandboxes/{id}`) directly via native `fetch` with `Authorization: Bearer <SANDCOVERY_API_KEY>` so it runs cleanly on Node 22 and Vercel.
- **Guardrails:** Clamp `ttl_seconds` to `60..180` (Sandcovery minimum is `60`). Always call `DELETE /api/v1/sandboxes/{id}` in `finally` and record `teardownConfirmed`, `sandboxId`, `provider`, and `durationMs` in the receipt. Pass dynamic parameters strictly as base64 JSON (never shell-interpolated).

### Optional Gemini (`GEMINI_API_KEY`)
- Used only for optional plain-English risk summary & reviewer guidance.
- Must gracefully fall back to deterministic prose templates when `GEMINI_API_KEY` is absent or rate-limited.

---

## 5. Security & Engineering Guardrails

- **SSRF Defense:** Never fetch arbitrary user-supplied URLs directly from server routes. Only call allowlisted origins (`https://wellknown.network`, `https://www.sandcovery.com`, and `https://generativelanguage.googleapis.com`). Pass `GEMINI_API_KEY` via `x-goog-api-key` header (never in URL query parameters). Validate all inputs with `zod`.
- **Input Limits:** Enforce strict size caps on pasted `mcp.json` payloads (max 64 KB, max 30 servers) to prevent DoS/combinatorial explosion in graph traversal.
- **Strict TypeScript:** `strict: true` and `noUncheckedIndexedAccess: true` are enabled. Do not use `any` unless strictly justified at an untyped SDK boundary (and narrow immediately with Zod).
- **Test Integrity:** Never weaken, skip, or delete existing tests to make a change pass. Add unit tests for every new engine rule, parser edge case, and API route.

---

## 6. Commands & Verification Workflow

Run before every commit:
```powershell
npm run typecheck
npm run lint
npm run test
npm run build
```
Local dev server:
```powershell
npm run dev
```
Adding API keys later:
```powershell
Copy-Item .env.example .env.local
# Fill in WELLKNOWN_API_KEY, SANDCOVERY_API_KEY, GEMINI_API_KEY in .env.local
```

---

## 7. Sprint Roadmap (Checkboxes)

- [x] **M1 — Architecture, CLAUDE.md, Next.js 15 Scaffold & Core Engine**
  - Docs, env/config, presets, `mcp.json` parser, taint classifier, Lethal Trifecta path finder, Min-Cut solver, adapter contracts, unit tests.
- [x] **M2 — Live API Routes + Wellknown & Sandcovery Integration**
  - `POST /api/analyze` (live Wellknown enrichment + safer replacement recommendations).
  - `POST /api/simulate` (Before vs After canary simulation in Sandcovery with teardown proof + deterministic fallback).
  - Optional Gemini narrative endpoint/helper.
- [x] **M3 — Hosted Remote MCP Server (`/api/mcp`)**
  - Streamable HTTP MCP transport via `@modelcontextprotocol/sdk`.
  - Tools: `analyze_mcp_stack`, `compute_min_cut_policy`, `simulate_blast_radius`, `find_safer_mcp_alternatives`.
  - Integration test invoking MCP tools directly.
- [x] **M4 — Interactive Web Workbench UI (Vercel-ready)**
  - Preset selector + `mcp.json` editor + Wellknown live server picker.
  - Visual Compositional Attack Graph (highlighting Lethal Trifecta chains & Min-Cut checkpoints).
  - Before-vs-After Canary Simulation Receipt (sandbox ID, exit codes, teardown proof, honest mode badge).
  - Exportable Human Oversight Policy JSON + Trust Receipt + MCP Connection Snippet.
- [x] **M5 — Production Polish, Vercel Deploy & Submission Assets**
  - Live Vercel deploy at `https://blastradius-beta.vercel.app`; live smoke test 13/13 & error/timeout hardening.
  - README architecture (Mermaid), MCP setup, provenance & abuse-protection docs; Claude Code `permissions.ask` export; GitHub Actions CI.
  - [x] Wellknown: observed tools / OAuth scopes / hidden-text classification; BlastRadius registered + ownership-verified (`blastradius`); registry-wide scan (`npm run scan:registry`).
  - [x] Sandcovery replays a three-server chain; tool-level prompt-friction KPI.
  - [x] 16:9 cover + PDF pitch deck (`node scripts/render-pitch.mjs`), video script and submission texts in `docs/submission/`.
  - [x] Runtime flow guard (Claude Code PreToolUse/PostToolUse hook, per-session taint) + Claude Code plugin (`plugins/blastradius`: audit skill, reviewer agent, hooks, hosted MCP) + offline demo `examples/guard-demo`; MCP prompt `audit_mcp_stack` and resource `blastradius://registry-insights`.
  - [ ] Still pending: record the 3:30–4:15 demo video.
  - [ ] Final submission before **Dec 13, 19:30 Astana**.
