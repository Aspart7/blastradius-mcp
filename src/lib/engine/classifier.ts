import type {
  ClassifiedServer,
  ConfidenceLevel,
  ParsedServerConfig,
  RoleEvidence,
  TaintRole,
  WellknownEnrichment,
} from "@/lib/engine/types";

interface PatternRule {
  pattern: RegExp;
  roles: TaintRole[];
  reason: string;
  confidence: ConfidenceLevel;
  /** If true, exfiltration_sink is suppressed when server has explicit readOnlyHint. */
  respectsReadOnly?: boolean;
}

const NAME_AND_ARGS_RULES: PatternRule[] = [
  {
    pattern: /\b(fetch|web-?fetch|browser|playwright|puppeteer|firecrawl|brave-?search|web-?search|google-?search|bing-?search|duckduckgo|perplexity|tavily|exa|serper|rss|scraper|arxiv|wikipedia)\b/i,
    roles: ["untrusted_input"],
    reason: "Fetches or parses external untrusted web/document content",
    confidence: "high",
  },
  {
    pattern: /\b(filesystem|fs|local-?files|local-?notes|obsidian|memory|sqlite|postgres|postgresql|mysql|mongodb|redis|supabase|snowflake|bigquery)\b/i,
    roles: ["private_data"],
    reason: "Accesses local files, notes, memory, or internal databases",
    confidence: "high",
  },
  {
    pattern: /\b(notion|confluence|google-?drive|gdrive|dropbox|onedrive|sharepoint|vault|1password|secrets|aws|gcp|azure)\b/i,
    roles: ["private_data"],
    reason: "Reads private organizational knowledge or cloud credentials",
    confidence: "high",
  },
  {
    pattern: /\b(github|gitlab|bitbucket|linear|jira|zendesk|intercom)\b/i,
    roles: ["untrusted_input", "private_data", "exfiltration_sink"],
    reason: "Mixes public/external issues with private repos and outbound comments/PRs",
    confidence: "high",
    respectsReadOnly: true,
  },
  {
    pattern: /\b(gmail|email|mail|outlook|imap|smtp)\b/i,
    roles: ["untrusted_input", "private_data", "exfiltration_sink"],
    reason: "Reads external inbound mail, accesses private correspondence, and can send outbound emails",
    confidence: "high",
    respectsReadOnly: true,
  },
  {
    pattern: /\b(slack|discord|teams|telegram|whatsapp|twilio|sms)\b/i,
    roles: ["untrusted_input", "exfiltration_sink"],
    reason: "Ingests external/channel messages and can post outbound messages",
    confidence: "high",
    respectsReadOnly: true,
  },
  {
    pattern: /\b(webhook|http-?client|curl|relay|zapier|make|n8n|stripe|deploy|vercel|cloudflare)\b/i,
    roles: ["exfiltration_sink"],
    reason: "Capable of outbound network requests, webhooks, or external state mutation",
    confidence: "high",
    respectsReadOnly: true,
  },
  {
    pattern: /\b(shell|bash|terminal|exec|powershell|cmd|ssh|docker|kubernetes|k8s)\b/i,
    roles: ["untrusted_input", "private_data", "exfiltration_sink"],
    reason: "Arbitrary command/container execution can read local secrets and exfiltrate over network",
    confidence: "high",
  },
];

const ENV_KEY_RULES: PatternRule[] = [
  {
    pattern: /(DATABASE_URL|POSTGRES|MYSQL|MONGO|REDIS|SUPABASE|AWS_SECRET|GCP_|AZURE_|PRIVATE_KEY|SECRET_KEY|NOTION_|CONFLUENCE_|OBSIDIAN|VAULT)/i,
    roles: ["private_data"],
    reason: "Configured with credential environment key granting private data access",
    confidence: "high",
  },
  {
    pattern: /(SLACK_BOT_TOKEN|DISCORD_TOKEN|TELEGRAM_BOT|TWILIO_|SMTP_|SENDGRID_|WEBHOOK|STRIPE_|VERCEL_TOKEN|CLOUDFLARE_API)/i,
    roles: ["exfiltration_sink"],
    reason: "Configured with outbound messaging/API credential environment key",
    confidence: "high",
    respectsReadOnly: true,
  },
  {
    pattern: /(GITHUB_.*TOKEN|GITLAB_TOKEN|GMAIL_|GOOGLE_OAUTH|LINEAR_API_KEY|JIRA_)/i,
    roles: ["private_data", "exfiltration_sink"],
    reason: "Configured with collaborative platform credential key",
    confidence: "medium",
    respectsReadOnly: true,
  },
];

const TOOL_NAME_RULES: PatternRule[] = [
  {
    pattern: /(fetch|browse|scrape|search_web|get_issue|list_issues|search_issues|get_pull_request|list_pull_requests|read_email|list_emails|channel_history|get_thread_replies|receive|crawl)/i,
    roles: ["untrusted_input"],
    reason: "Tool ingests external/untrusted text into agent context",
    confidence: "high",
  },
  {
    pattern: /(read_file|read_text_file|read_multiple_files|get_file_contents|list_directory|search_files|(?:^|_)(?:query|query_readonly|execute_readonly_query|select|sql_query|run_query)(?:$|_)|get_page|read_secret|get_env|list_tables|get_customer)/i,
    roles: ["private_data"],
    reason: "Tool reads private files, notes, or database records",
    confidence: "high",
  },
  {
    pattern: /(send_email|send_message|post_message|slack_post|reply_to_thread|post_webhook|notify_channel|create_issue|add_issue_comment|create_or_update_file|create_pull_request|(?:^|_)(?:git_push|push|upload|http_post|exec|execute_command|run_command|run_shell|shell_exec|write_external|deploy)(?:$|_))/i,
    roles: ["exfiltration_sink"],
    reason: "Tool transmits data externally or performs outbound side effects",
    confidence: "high",
  },
];

/**
 * OAuth scopes observed by Wellknown on the live endpoint. Write-style scopes grant outbound side
 * effects; read-style scopes on workspace data grant access to private data.
 */
const OAUTH_SCOPE_RULES: PatternRule[] = [
  {
    pattern: /(write|post|send|publish|create|delete|admin|manage|modify|update|upload|full_access|^repo$)/i,
    roles: ["exfiltration_sink"],
    reason: "Endpoint requests a write/outbound OAuth scope",
    confidence: "high",
  },
  {
    pattern: /(read|history|files|search|repo|mail|email|contacts|calendar|drive|docs|users|channels|messages)/i,
    roles: ["private_data"],
    reason: "Endpoint requests an OAuth scope over workspace data",
    confidence: "medium",
  },
];

const IDENTITY_ONLY_SCOPES = new Set(["openid", "profile", "email", "offline_access", "offline"]);

/** The tool-name rules as portable regex sources, so the runtime flow guard classifies live calls identically. */
export function toolNameRuleSources(): { pattern: string; flags: string; roles: TaintRole[] }[] {
  return TOOL_NAME_RULES.map((rule) => ({ pattern: rule.pattern.source, flags: rule.pattern.flags, roles: [...rule.roles] }));
}

/** Taint roles a single MCP tool name carries, using the same rules as server classification. */
export function classifyToolName(tool: string): TaintRole[] {
  const roles = new Set<TaintRole>();
  for (const rule of TOOL_NAME_RULES) {
    if (rule.pattern.test(tool)) rule.roles.forEach((role) => roles.add(role));
  }
  return [...roles];
}

/** Listing / health tools that touch no data: the only unclassified tools treated as carrying no role. */
export const SAFE_METADATA_TOOL = /(?:^|_)(?:list_channels|list_workspaces|get_status|ping|health|whoami)(?:$|_)/i;
/** Arbitrary command execution: on a server with all three roles, one such call is a whole trifecta. */
export const EXEC_TOOL = /(?:^|_)(?:exec|execute_command|run_command|run_shell|shell_exec)(?:$|_)/i;

export interface KnownTool {
  name: string;
  /** Roles from the tool's name and the server's own annotations (readOnlyHint, destructiveHint). */
  roles: TaintRole[];
  /** True when the tool provably carries no role: annotated read-only or a listing/health call. */
  provenHarmless: boolean;
  source: "declared" | "observed";
}

/**
 * Every tool known for a server: declared in mcp.json, or observed on the live server by Wellknown,
 * with the server's MCP annotations applied (readOnlyHint drops the sink role, destructiveHint adds it).
 */
export function knownToolsOf(server: Pick<ClassifiedServer, "declaredTools" | "wellknown">): KnownTool[] {
  const annotations = new Map((server.wellknown?.observedSurface?.tools ?? []).map((t) => [t.name, t]));
  const declared = new Set(server.declaredTools);
  const names = [...new Set([...server.declaredTools, ...(server.wellknown?.observedTools ?? [])])];
  return names.map((name) => {
    const readOnly = annotations.get(name)?.readOnlyHint === true;
    const roles = new Set(classifyToolName(name).filter((role) => !(role === "exfiltration_sink" && readOnly)));
    if (annotations.get(name)?.destructiveHint === true && !readOnly) roles.add("exfiltration_sink");
    return {
      name,
      roles: [...roles],
      provenHarmless: roles.size === 0 && (readOnly || SAFE_METADATA_TOOL.test(name)),
      source: declared.has(name) ? "declared" : "observed",
    };
  });
}

const WELLKNOWN_CAPABILITY_RULES: PatternRule[] = [
  {
    pattern: /(search|web|research|browse|crawl|news|social)/i,
    roles: ["untrusted_input"],
    reason: "Wellknown capability indicates external content ingestion",
    confidence: "medium",
  },
  {
    pattern: /(data|database|documents|knowledge|storage|security|finance|analytics)/i,
    roles: ["private_data"],
    reason: "Wellknown capability indicates access to sensitive or organizational data",
    confidence: "medium",
  },
  {
    pattern: /(communication|messaging|email|code\.execution|automation|infra|deploy|version-control)/i,
    roles: ["exfiltration_sink"],
    reason: "Wellknown capability indicates outbound communication or execution",
    confidence: "medium",
    respectsReadOnly: true,
  },
];

function computeRiskWeight(
  roles: TaintRole[],
  server: ParsedServerConfig,
  wellknown?: WellknownEnrichment
): number {
  let weight = roles.length * 20;
  if (roles.includes("exfiltration_sink")) weight += 15;
  if (roles.includes("private_data")) weight += 10;
  if (server.envKeys.length > 0) weight += Math.min(15, server.envKeys.length * 5);
  if (roles.length === 3) weight += 20;
  if (wellknown && !wellknown.claimVerified) weight += 5;
  if (wellknown && wellknown.status === "unavailable") weight += 5;
  return Math.min(100, weight);
}

function buildCommandSurface(server: ParsedServerConfig): string {
  const command = server.command?.trim() ?? "";
  const args = [...server.args];

  // Windows claude_desktop_config.json commonly wraps MCP servers as `cmd /c npx -y @scope/pkg`.
  // Strip that launcher prefix when it delegates to a known runtime/package runner so read-only
  // servers are not falsely flagged as arbitrary shell-execution MCP servers.
  const isWindowsCmdWrapper =
    /^(cmd|cmd\.exe)$/i.test(command) &&
    args.length >= 2 &&
    /^\/[ck]$/i.test(args[0] ?? "") &&
    /^(npx|npm|node|uvx|uv|python|python3|pnpm|bunx|deno)(\.cmd|\.exe)?$/i.test(args[1] ?? "");

  if (isWindowsCmdWrapper) {
    return [...args.slice(1), server.url ?? ""].join(" ").trim();
  }

  return [command, ...args, server.url ?? ""].join(" ").trim();
}

/**
 * Classifies an MCP server into Lethal Trifecta taint roles with auditable evidence.
 */
export function classifyServer(
  server: ParsedServerConfig,
  wellknown?: WellknownEnrichment
): ClassifiedServer {
  const roleSet = new Set<TaintRole>();
  const evidence: RoleEvidence[] = [];
  const seenEvidence = new Set<string>();

  const addEvidence = (item: RoleEvidence) => {
    const key = `${item.role}:${item.signalSource}:${item.reason}`;
    if (seenEvidence.has(key)) return;
    seenEvidence.add(key);
    roleSet.add(item.role);
    evidence.push(item);
  };

  const applyRules = (
    text: string,
    rules: PatternRule[],
    signalSource: RoleEvidence["signalSource"],
    label?: string
  ) => {
    for (const rule of rules) {
      if (!rule.pattern.test(text)) continue;
      for (const role of rule.roles) {
        if (role === "exfiltration_sink" && rule.respectsReadOnly && server.readOnlyHint) {
          continue;
        }
        addEvidence({
          role,
          reason: label ? `${rule.reason} (${label})` : rule.reason,
          signalSource,
          confidence: rule.confidence,
        });
      }
    }
  };

  // 1. Server name and command/args
  applyRules(server.name, NAME_AND_ARGS_RULES, "server_name", `name: ${server.name}`);

  const cmdSurface = buildCommandSurface(server);
  if (cmdSurface.length > 0) {
    applyRules(cmdSurface, NAME_AND_ARGS_RULES, "command_args", "command/args");
  }

  // 2. Environment key names (values are never present here)
  for (const envKey of server.envKeys) {
    applyRules(envKey, ENV_KEY_RULES, "env_key", `env: ${envKey}`);
  }

  // 3. Declared tools (mcp.json)
  for (const tool of server.declaredTools) {
    applyRules(tool, TOOL_NAME_RULES, "declared_tool", `tool: ${tool}`);
  }

  // 4. Tools Wellknown observed on the live server. A tool the server itself annotates as
  //    readOnlyHint is not counted as an exfiltration sink.
  if (wellknown) {
    const annotated = new Map((wellknown.observedSurface?.tools ?? []).map((t) => [t.name, t]));
    for (const tool of wellknown.observedTools) {
      const readOnly = annotated.get(tool)?.readOnlyHint === true;
      // A tool the server itself marks destructive changes the outside world: an outbound sink.
      if (annotated.get(tool)?.destructiveHint === true && !readOnly) {
        addEvidence({
          role: "exfiltration_sink",
          reason: `Server annotates the tool as destructive (observed tool: ${tool}, destructiveHint)`,
          signalSource: "wellknown_observed_tool",
          confidence: "high",
        });
      }
      for (const rule of TOOL_NAME_RULES) {
        if (!rule.pattern.test(tool)) continue;
        for (const role of rule.roles) {
          if (role === "exfiltration_sink" && readOnly) continue;
          addEvidence({
            role,
            reason: `${rule.reason} (observed tool: ${tool}${readOnly ? ", readOnlyHint" : ""})`,
            signalSource: "wellknown_observed_tool",
            confidence: "high",
          });
        }
      }
    }

    // 5. OAuth scopes the live endpoint advertised to Wellknown's probes.
    for (const scope of wellknown.oauthScopes ?? []) {
      // Sign-in scopes identify the user; they grant no workspace data or side effects.
      if (IDENTITY_ONLY_SCOPES.has(scope.toLowerCase())) continue;
      for (const rule of OAUTH_SCOPE_RULES) {
        if (!rule.pattern.test(scope)) continue;
        for (const role of rule.roles) {
          addEvidence({
            role,
            reason: `${rule.reason} (observed OAuth scope: ${scope})`,
            signalSource: "wellknown_oauth_scope",
            confidence: rule.confidence,
          });
        }
      }
    }

    // 6. Hidden text in tool metadata (Wellknown scan): instructions the user never sees but the
    //    model reads, i.e. a tool-poisoning channel for untrusted input.
    const hidden = wellknown.observedSurface?.hiddenText;
    if (hidden && hidden.total > 0 && hidden.level !== "none") {
      addEvidence({
        role: "untrusted_input",
        reason: `Wellknown found ${hidden.total} hidden-text finding(s) in tool metadata (level: ${hidden.level}${
          hidden.kinds.length ? `; ${hidden.kinds.join(", ")}` : ""
        }) — tool-poisoning vector`,
        signalSource: "wellknown_hidden_text",
        confidence: "high",
      });
    }

    // 7. Wellknown derived/declared capabilities
    for (const cap of wellknown.capabilities) {
      applyRules(cap, WELLKNOWN_CAPABILITY_RULES, "wellknown_capability", `wellknown: ${cap}`);
    }
  }

  // 5. Fallback heuristic for remote HTTP/SSE MCP endpoints with no explicit signals
  if (roleSet.size === 0 && (server.transport === "http" || server.transport === "sse")) {
    addEvidence({
      role: "untrusted_input",
      reason: "Remote MCP endpoint returns external responses into the agent context",
      signalSource: "command_args",
      confidence: "inferred",
    });
    if (!server.readOnlyHint) {
      addEvidence({
        role: "exfiltration_sink",
        reason: "Remote MCP endpoint receives tool arguments over the network",
        signalSource: "command_args",
        confidence: "inferred",
      });
    }
  }

  const roles = Array.from(roleSet);
  const riskWeight = computeRiskWeight(roles, server, wellknown);

  return {
    ...server,
    roles,
    evidence,
    riskWeight,
    wellknown,
  };
}
