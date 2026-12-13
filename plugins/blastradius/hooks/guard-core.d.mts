export type GuardRole = "untrusted_input" | "private_data" | "exfiltration_sink";

export interface GuardServerEntry {
  /** Every role the analysis found on the server. */
  roles: GuardRole[];
  /** Roles of tools the analysis knows (declared in mcp.json or observed by Wellknown). */
  tools: Record<string, GuardRole[]>;
}

export interface GuardPolicy {
  schema: "blastradius.runtime-guard/v1";
  stackId?: string;
  generatedAt?: string;
  mode: "ask" | "deny";
  servers: Record<string, GuardServerEntry>;
  nativeTools: Record<string, GuardRole[]>;
  unknownServerRoles: GuardRole[];
  ignoreServers: string[];
  toolNameRules: { pattern: string; flags: string; roles: GuardRole[] }[];
  /** Tool names that run arbitrary commands; on a server with all three roles they carry all three. */
  execToolPattern?: { pattern: string; flags: string };
}

export interface GuardEvent {
  role: GuardRole;
  toolName: string;
  at: string;
}

export interface GuardState {
  events: GuardEvent[];
}

export interface GuardVerdict {
  decision: "none" | "ask" | "deny";
  reason?: string;
  roles: GuardRole[];
  basis: string;
}

export const GUARD_SCHEMA: "blastradius.runtime-guard/v1";
export function parseToolName(
  toolName: unknown
): { kind: "mcp"; server: string; tool: string } | { kind: "native"; server: null; tool: string } | null;
export function callLabel(toolName: string): string;
export function rolesForCall(policy: GuardPolicy, toolName: string): { roles: GuardRole[]; basis: string };
export function emptyState(): GuardState;
export function parseState(text: string): GuardState;
export function decide(policy: GuardPolicy, state: GuardState, toolName: string): GuardVerdict;
export function eventsForCompletedCall(policy: GuardPolicy, toolName: string, at: string): GuardEvent[];
export function untrustedNotice(state: GuardState, newEvents: GuardEvent[]): string | null;
export function replaySession(
  policy: GuardPolicy,
  toolNames: string[]
): { prompts: { toolName: string; decision: "ask" | "deny"; reason?: string }[]; finalState: GuardState };
