#!/usr/bin/env node
// BlastRadius flow guard: Claude Code PreToolUse / PostToolUse hook.
//
// Reads the hook event on stdin, the stack policy from <project>/.claude/blastradius-guard.json
// (written by the BlastRadius `compute_min_cut_policy` tool or the web workbench), and a per-session
// taint log. Asks the user only when a call would complete a Lethal Trifecta in this session.
// No policy file means the guard is not configured for this project: it stays silent.
// Dependency-free; Node 18+.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  decide,
  eventsForCompletedCall,
  GUARD_SCHEMA,
  parseState,
  untrustedNotice,
} from "./guard-core.mjs";

const POLICY_RELATIVE_PATH = join(".claude", "blastradius-guard.json");

function emit(payload) {
  process.stdout.write(JSON.stringify(payload));
}

function stateFileFor(sessionId) {
  const dir = process.env.BLASTRADIUS_GUARD_STATE_DIR || join(tmpdir(), "blastradius-guard");
  mkdirSync(dir, { recursive: true });
  const safeId = String(sessionId ?? "").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 128) || "no-session";
  return join(dir, `${safeId}.jsonl`);
}

/**
 * The policy file: an explicit BLASTRADIUS_GUARD_POLICY, else the project's (CLAUDE_PROJECT_DIR),
 * else the nearest .claude/blastradius-guard.json walking up from the session's cwd, so a session
 * started in a subfolder of the project is still guarded.
 */
function findPolicyPath(input) {
  if (process.env.BLASTRADIUS_GUARD_POLICY) return process.env.BLASTRADIUS_GUARD_POLICY;
  if (process.env.CLAUDE_PROJECT_DIR) return join(process.env.CLAUDE_PROJECT_DIR, POLICY_RELATIVE_PATH);
  let dir = resolve(typeof input.cwd === "string" && input.cwd ? input.cwd : process.cwd());
  for (;;) {
    const candidate = join(dir, POLICY_RELATIVE_PATH);
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

function readInput() {
  try {
    return JSON.parse(readFileSync(0, "utf8") || "null");
  } catch {
    return null;
  }
}

function main() {
  const input = readInput();
  if (!input || typeof input !== "object") {
    process.stderr.write("BlastRadius guard: could not parse the hook input.\n");
    process.exit(2);
  }

  const event = input.hook_event_name;
  const policyPath = findPolicyPath(input);
  if (!policyPath || !existsSync(policyPath)) return; // Not configured for this project.

  try {
    const policy = JSON.parse(readFileSync(policyPath, "utf8"));
    if (policy?.schema !== GUARD_SCHEMA) {
      throw new Error(`unsupported policy schema ${JSON.stringify(policy?.schema)}`);
    }
    if (typeof input.tool_name !== "string" || input.tool_name.trim() === "") {
      throw new Error("the hook input has no tool name");
    }
    const stateFile = stateFileFor(input.session_id);
    const state = parseState(existsSync(stateFile) ? readFileSync(stateFile, "utf8") : "");

    if (event === "PreToolUse") {
      const verdict = decide(policy, state, input.tool_name);
      if (verdict.decision !== "none") {
        emit({
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: verdict.decision,
            permissionDecisionReason: verdict.reason,
          },
        });
      }
      return;
    }

    if (event === "PostToolUse") {
      const events = eventsForCompletedCall(policy, input.tool_name, new Date().toISOString());
      if (events.length === 0) return;
      // Append-only, one line per event: parallel tool calls cannot overwrite each other's taint.
      appendFileSync(stateFile, events.map((e) => JSON.stringify(e)).join("\n") + "\n");
      const notice = untrustedNotice(state, events);
      if (notice) emit({ hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: notice } });
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (event === "PreToolUse") {
      // Fail closed: a broken guard asks instead of silently letting the call through.
      emit({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "ask",
          permissionDecisionReason: `BlastRadius flow guard could not evaluate this call (${message}); asking to stay safe.`,
        },
      });
      return;
    }
    process.stderr.write(`BlastRadius guard: ${message}\n`);
  }
}

main();
