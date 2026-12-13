import { describe, expect, it } from "vitest";
import { buildCiWorkflowYaml, CI_WORKFLOW_PATH } from "@/components/ciWorkflow";

describe("CI Gate GitHub Action export", () => {
  const yaml = buildCiWorkflowYaml("https://blastradius.example.app", 77);

  it("targets the standard workflow path and triggers on MCP config changes in PRs", () => {
    expect(CI_WORKFLOW_PATH).toBe(".github/workflows/blastradius-mcp-gate.yml");
    expect(yaml).toMatch(/^name: BlastRadius MCP Gate/);
    expect(yaml).toContain("pull_request:");
    expect(yaml).toContain('"**/mcp.json"');
    expect(yaml).toContain('"**/claude_desktop_config.json"');
  });

  it("posts to this deployment's /api/analyze and fails at the score threshold", () => {
    expect(yaml).toContain("BLASTRADIUS_URL: https://blastradius.example.app");
    expect(yaml).toContain('"$BLASTRADIUS_URL/api/analyze"');
    expect(yaml).toContain('MAX_BLAST_RADIUS_SCORE: "77"');
    expect(yaml).toContain('if [ "$SCORE" -ge "$MAX_BLAST_RADIUS_SCORE" ]');
    expect(yaml).toContain("exit 1");
  });

  it("redacts env values before uploading and requests no live enrichment", () => {
    expect(yaml).toContain('.env |= map_values(\\"<redacted>\\")'.replace(/\\"/g, '"'));
    expect(yaml).toContain('.headers |= map_values("<redacted>")');
    expect(yaml).toContain("enrichWithWellknown: false");
    expect(yaml).toContain("permissions:\n  contents: read");
    // Uses only spaces for YAML indentation.
    expect(yaml).not.toMatch(/\t/);
  });
});
