// Renders the pitch deck (PDF) and the 16:9 covers (PNG) with headless Chrome/Edge.
// Registry numbers come from src/data/registry-insights.json (produced by `npm run scan:registry`).
// Usage: node scripts/render-pitch.mjs
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const root = resolve(import.meta.dirname, "..");
const pitch = resolve(root, "docs", "pitch");

const browser = [
  process.env.CHROME_PATH,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/google-chrome",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].find((p) => p && existsSync(p));
if (!browser) throw new Error("No Chrome/Edge found; set CHROME_PATH.");

const insights = JSON.parse(readFileSync(resolve(root, "src", "data", "registry-insights.json"), "utf8"));
const pct = (v) => {
  const p = v * 100;
  return p < 10 ? String(Number(p.toFixed(1))) : String(Math.round(p));
};
const tokens = {
  SAMPLE: String(insights.source.sampleSize),
  SINGLE: pct(insights.evidence.singleServerTrifecta),
  PAIRS: pct(insights.evidence.lethalPairs),
  STACKS: pct(insights.evidence.lethalFourServerStacks),
  ROLE_U: pct(insights.evidence.roleShare.untrusted_input),
  ROLE_P: pct(insights.evidence.roleShare.private_data),
  ROLE_S: pct(insights.evidence.roleShare.exfiltration_sink),
  OBS_STACKS: pct(insights.observed.lethalFourServerStacks),
  AUTH_BOUNDARY: pct(insights.surface.authBoundaryOrUnobserved),
  SAMPLING: `${insights.source.sampleSize} of ${insights.source.populationSize.toLocaleString("en-US")} live remote MCP servers, random pages`,
  SCAN_DATE: insights.generatedAt.slice(0, 10),
};

let html = readFileSync(resolve(pitch, "deck.template.html"), "utf8");
for (const [key, value] of Object.entries(tokens)) html = html.replaceAll(`{{${key}}}`, value);
const leftover = html.match(/\{\{[A-Z_]+\}\}/g);
if (leftover) throw new Error(`Unfilled tokens: ${leftover.join(", ")}`);
writeFileSync(resolve(pitch, "deck.html"), html);

const common = ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--no-default-browser-check"];
// The deck loads local files (cover-render.webp, workbench-shot.png, the Bahnschrift font) from docs/pitch and disk.
const pdfPath = resolve(pitch, "BlastRadius-pitch-deck.pdf");
const pdfBefore = existsSync(pdfPath) ? statSync(pdfPath).mtimeMs : 0;
execFileSync(browser, [
  ...common,
  "--allow-file-access-from-files",
  "--virtual-time-budget=5000",
  "--no-pdf-header-footer",
  `--print-to-pdf=${pdfPath}`,
  pathToFileURL(resolve(pitch, "deck.html")).href,
]);
// Chrome exits 0 even when it cannot overwrite the file (for example while a PDF viewer holds it open).
if (!existsSync(pdfPath) || statSync(pdfPath).mtimeMs <= pdfBefore) {
  throw new Error(`${pdfPath} was not rewritten. Close any program that has it open and run again.`);
}
// Covers load the Bahnschrift variable font (width axis) and the 3D render from disk.
const covers = [
  ["cover.html", "BlastRadius-cover-16x9.png"],
  ["cover-strands.html", "BlastRadius-cover-strands.png"],
];
for (const [page, png] of covers) {
  execFileSync(browser, [
    ...common,
    "--window-size=1920,1080",
    "--force-device-scale-factor=1",
    "--allow-file-access-from-files",
    "--virtual-time-budget=3000",
    `--screenshot=${resolve(pitch, png)}`,
    pathToFileURL(resolve(pitch, page)).href,
  ]);
}
console.log("rendered", tokens);
