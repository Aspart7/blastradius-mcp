# BlastRadius

**Compositional Multi-MCP Attack Simulator & Min-Cut Human Oversight Engine**

> Built from scratch for **Agent Stack 48** (`Track 02 — Tools & Toolkits for AI Agents` + Wellknown + Sandcovery + Human+Tech Week Area 04).

Individually safe MCP servers can combine into a **Lethal Trifecta** (`Untrusted Input -> Private Data -> External Exfiltration Sink`) inside a single AI agent stack. BlastRadius maps every cross-server exfiltration path, computes the **exact Minimum Cut** of human-approval checkpoints needed to sever 100% of lethal chains without alert fatigue, suggests safer **Wellknown** alternatives, and proves remediation with Before-vs-After canary simulations in ephemeral **Sandcovery** sandboxes.

---

## Quick Start

```bash
npm install
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000`.

> **No API keys yet?** Everything runs cleanly out of the box:
> - **Core Engine** (parser, Lethal Trifecta graph, exact Min-Cut solver) runs 100% locally.
> - **Wellknown API** works anonymously (`30 req/min`) and upgrades to `120 req/min` once `WELLKNOWN_API_KEY` is set.
> - **Sandcovery Simulator** runs in honest `deterministic_fallback` mode until `SANDCOVERY_API_KEY` is added, then switches automatically to `sandcovery_live` ephemeral sandboxes.
> - **Gemini Narratives** use deterministic templates until `GEMINI_API_KEY` is added.

---

## Verification Commands

```bash
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## Architecture & Development Guide

- System architecture & algorithms: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- Claude Code engineering playbook: [`CLAUDE.md`](./CLAUDE.md)
- Environment template: [`.env.example`](./.env.example)

---

## Project Structure

```text
src/
├── app/              # Next.js 15 App Router UI + /api/* endpoints (including /api/mcp)
└── lib/
    ├── config/       # Typed environment reader (no secret leakage)
    ├── presets/      # 3 realistic 1-click MCP stack presets
    ├── engine/       # Parser, taint classifier, Lethal Trifecta graph, Min-Cut solver, policy builder
    └── adapters/     # Wellknown, Sandcovery, and optional Gemini adapters
```
