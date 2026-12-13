# agent-stack/.mcp.json

The MCP stack a team's agent runs with, kept in git like any other config. CI job
`BlastRadius gate on agent-stack/.mcp.json` scores it on every push and pull request through the hosted
`/api/analyze` (env and header values are redacted before they leave the runner) and fails when the
stack holds a Lethal Trifecta chain. On a pull request it also comments the score change against the
base branch.

Live example of the gate blocking a change: see the README section "CI gate".