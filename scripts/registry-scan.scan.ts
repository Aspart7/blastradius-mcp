/**
 * Registry scan: samples live remote MCP servers from Wellknown, enriches each with the production
 * adapter (record + observed tools/list), classifies it with the production classifier, and writes:
 *   data/registry-scan.json           per-server entries (reproducible evidence)
 *   src/data/registry-insights.json   aggregate statistics shown in the Workbench and README
 *
 * Run: npm run scan:registry   (needs network; uses WELLKNOWN_API_KEY from .env.local if present,
 * never printed). Sampling is seeded so the same population gives the same sample.
 * The raw enrichments are cached in data/.cache (gitignored); SCAN_REUSE=1 re-classifies that
 * snapshot offline, e.g. after a classifier change.
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { it } from "vitest";
import { clearWellknownCache, fetchWellknownAgentEnrichment } from "@/lib/adapters/wellknown";
import type { WellknownEnrichment } from "@/lib/engine/types";
import { classifyRegistryRecord, mulberry32, summarizeRegistryScan, type RegistryScanEntry } from "@/lib/registry/insights";

const CACHE = join("data", ".cache", "registry-enrichments.json");
interface Snapshot {
  total: number;
  window: number;
  offsets: number[];
  failed: number;
  enrichments: WellknownEnrichment[];
}

const BASE = "https://wellknown.network/api/v1/search";
const QUERY = "server";
const FILTERS = "kind=mcp_server&status=live&remote=true&sort=recent";
const PAGE_SIZE = 100;
/** Wellknown search rejects offset > 10000, so pages are drawn from the first 10,100 results. */
const MAX_REACHABLE = 10_100;
const PAGES = Number(process.env.SCAN_PAGES ?? 3);
const SEED = Number(process.env.SCAN_SEED ?? 4848);
const SPACING_MS = 1100; // two requests per server -> ~109 req/min, under the 120/min keyed limit

function loadKeyFromEnvLocal(): void {
  if (process.env.WELLKNOWN_API_KEY || !existsSync(".env.local")) return;
  const line = readFileSync(".env.local", "utf8")
    .split(/\r?\n/)
    .find((l) => l.startsWith("WELLKNOWN_API_KEY="));
  const value = line?.slice("WELLKNOWN_API_KEY=".length).trim();
  if (value) process.env.WELLKNOWN_API_KEY = value;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function searchPage(offset: number): Promise<{ total: number; handles: string[] }> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (process.env.WELLKNOWN_API_KEY) headers.Authorization = `Bearer ${process.env.WELLKNOWN_API_KEY}`;
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch(`${BASE}?q=${QUERY}&${FILTERS}&limit=${PAGE_SIZE}&offset=${offset}`, { headers });
    if (res.status === 429) {
      await sleep(15_000);
      continue;
    }
    if (!res.ok) throw new Error(`search HTTP ${res.status}`);
    const body = (await res.json()) as { total?: number; results?: Array<{ handle?: string; protocols?: string[] }> };
    return {
      total: body.total ?? 0,
      handles: (body.results ?? [])
        .filter((r) => typeof r.handle === "string" && (r.protocols ?? []).includes("mcp"))
        .map((r) => r.handle!),
    };
  }
  throw new Error("search rate-limited repeatedly");
}

it(
  "scans the Wellknown registry",
  async () => {
    const snapshot = process.env.SCAN_REUSE === "1" ? (JSON.parse(readFileSync(CACHE, "utf8")) as Snapshot) : await collect();
    const { total, window, offsets, failed } = snapshot;
    const entries: RegistryScanEntry[] = snapshot.enrichments.map(classifyRegistryRecord);

    const generatedAt = new Date().toISOString();
    const insights = summarizeRegistryScan(
      entries,
      {
        query: `GET /api/v1/search?q=${QUERY}&${FILTERS}`,
        populationSize: total,
        sampling: `${PAGES} seeded-random pages of ${PAGE_SIZE} from the ${window} most recently updated records (API offset cap) (seed ${SEED}, offsets ${offsets.join(", ")}); ${failed} record(s) could not be fetched and are excluded`,
      },
      generatedAt
    );

    mkdirSync(join("src", "data"), { recursive: true });
    writeFileSync(join("data", "registry-scan.json"), JSON.stringify({ generatedAt, entries }, null, 1) + "\n");
    writeFileSync(join("src", "data", "registry-insights.json"), JSON.stringify(insights, null, 2) + "\n");
    console.log(JSON.stringify({ evidence: insights.evidence, observed: insights.observed, surface: insights.surface }, null, 2));
  },
  60 * 60 * 1000
);

async function collect(): Promise<Snapshot> {
    loadKeyFromEnvLocal();
    const { total } = await searchPage(0);
    const rand = mulberry32(SEED);
    const window = Math.min(total, MAX_REACHABLE);
    const maxOffset = Math.max(0, window - PAGE_SIZE);
    const offsets = new Set<number>();
    while (offsets.size < PAGES) offsets.add(Math.floor((rand() * maxOffset) / PAGE_SIZE) * PAGE_SIZE);

    const handles = new Set<string>();
    for (const offset of [...offsets].sort((a, b) => a - b)) {
      (await searchPage(offset)).handles.forEach((h) => handles.add(h));
      await sleep(SPACING_MS);
    }
    console.log(`population=${total} offsets=${[...offsets].join(",")} sample=${handles.size}`);

    const enrichments: WellknownEnrichment[] = [];
    let failed = 0;
    for (const handle of handles) {
      clearWellknownCache();
      const enrichment = await fetchWellknownAgentEnrichment(handle);
      if (enrichment) enrichments.push(enrichment);
      else failed += 1;
      if (enrichments.length % 50 === 0) console.log(`  ${enrichments.length}/${handles.size} fetched (${failed} failed)`);
      await sleep(SPACING_MS);
    }

    const snapshot: Snapshot = { total, window, offsets: [...offsets].sort((a, b) => a - b), failed, enrichments };
    mkdirSync(join("data", ".cache"), { recursive: true });
    writeFileSync(CACHE, JSON.stringify(snapshot) + "\n");
    return snapshot;
}
