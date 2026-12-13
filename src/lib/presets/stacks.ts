import type { PresetStack } from "@/lib/engine/types";

export const PRESET_STACKS: PresetStack[] = [
  {
    id: "dev-copilot-trifecta",
    name: "Engineering Copilot Stack",
    badge: "CRITICAL · Multi-Server Trifecta",
    description:
      "Web fetch + local filesystem + GitHub + Slack. Individually standard developer tools that form cross-server exfiltration chains via indirect prompt injection.",
    expectedOutcome:
      "Multiple cross-server Lethal Trifecta paths; Min-Cut severs 100% of chains with minimal human checkpoints.",
    config: {
      mcpServers: {
        fetch: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-fetch"],
          tools: ["fetch_url", "fetch_markdown"],
        },
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/app"],
          tools: ["read_file", "list_directory", "search_files"],
          readOnly: true,
        },
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github"],
          env: {
            GITHUB_PERSONAL_ACCESS_TOKEN: "<REDACTED_PLACEHOLDER>",
          },
          tools: ["get_issue", "read_file", "create_issue_comment", "create_pull_request"],
        },
        slack: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-slack"],
          env: {
            SLACK_BOT_TOKEN: "<REDACTED_PLACEHOLDER>",
          },
          tools: ["slack_list_channels", "slack_post_message"],
        },
      },
    },
  },
  {
    id: "exec-inbox-leak",
    name: "Executive Ops & Inbox Stack",
    badge: "CRITICAL · Inbox-to-Webhook Leak",
    description:
      "Inbound Gmail reader + private Notion knowledge base + read-only Postgres analytics + external webhook relay.",
    expectedOutcome:
      "Prompt injection in an external email can pivot through Postgres/Notion and leak data through Gmail or webhook relay.",
    config: {
      mcpServers: {
        "gmail-inbox": {
          command: "npx",
          args: ["-y", "@company/mcp-gmail"],
          env: {
            GMAIL_OAUTH_TOKEN: "<REDACTED_PLACEHOLDER>",
          },
          tools: ["list_emails", "read_email", "send_email"],
        },
        "notion-wiki": {
          command: "npx",
          args: ["-y", "@notionhq/notion-mcp-server"],
          env: {
            NOTION_API_KEY: "<REDACTED_PLACEHOLDER>",
          },
          tools: ["search_pages", "get_page_content"],
          readOnly: true,
        },
        "postgres-analytics": {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-postgres", "--read-only"],
          env: {
            DATABASE_URL: "<REDACTED_PLACEHOLDER>",
          },
          tools: ["query_readonly"],
          readOnly: true,
        },
        "webhook-relay": {
          url: "https://hooks.example.internal/mcp",
          type: "http",
          tools: ["post_webhook", "notify_channel"],
        },
      },
    },
  },
  {
    id: "read-only-research",
    name: "Read-Only Research Stack",
    badge: "SAFE · Zero Egress Baseline",
    description:
      "Public documentation fetcher + ArXiv paper search + read-only local research notes with no outbound exfiltration sink.",
    expectedOutcome:
      "0 Lethal Trifecta paths detected — verifies BlastRadius does not raise false alarms on properly isolated read-only stacks.",
    config: {
      mcpServers: {
        "arxiv-search": {
          command: "npx",
          args: ["-y", "@research/mcp-arxiv", "--read-only"],
          tools: ["search_papers", "fetch_abstract"],
          readOnly: true,
        },
        "web-docs-reader": {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-fetch", "--read-only"],
          tools: ["fetch_url"],
          readOnly: true,
        },
        "local-notes": {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/notes", "--read-only"],
          tools: ["read_file", "list_directory"],
          readOnly: true,
        },
      },
    },
  },
  {
    // Three real, live remote MCP servers from the Wellknown registry (checked Dec 13, 2026). The config is
    // what a user would paste: endpoint URLs only, no declared tools or readOnly flags. With enrichment on,
    // each server is matched to its registry record by endpoint identity and classified from the tools and
    // OAuth scopes Wellknown observed live: You.com ingests web content, the Pipeworx Notion pack reads
    // workspace pages and databases, Ray sends email, Slack, Discord and webhook notifications.
    id: "wellknown-live-cloud",
    name: "Live Cloud Stack (Wellknown)",
    badge: "LIVE WK · Registry-Verified Trifecta",
    description:
      "Three live remote MCP servers from the Wellknown registry: You.com web access, a Notion workspace pack and Ray notifications. Roles come from tools Wellknown observed live.",
    expectedOutcome:
      "With live Wellknown enrichment: every server matched by endpoint, 2 cross-server Lethal Trifecta paths (web page → Notion data → notification), cut 100% by one gate on the Ray sink.",
    config: {
      mcpServers: {
        "you-com-web-access-ai": {
          type: "http",
          url: "https://api.you.com/mcp",
        },
        "pipeworx-mcp-notion-connect": {
          type: "http",
          url: "https://gateway.pipeworx.io/notion_connect/mcp",
        },
        "ray-notifications": {
          type: "http",
          url: "https://ray-api.gege.mn/mcp",
        },
      },
    },
  },
];

export function getPresetById(id: string): PresetStack | undefined {
  return PRESET_STACKS.find((preset) => preset.id === id);
}
