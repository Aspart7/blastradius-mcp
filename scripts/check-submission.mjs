// Checks docs/submission/SUBMISSION.md against the lablab.ai form limits.
// Usage: node scripts/check-submission.mjs   (exit code 1 when a field is out of bounds)
import { readFileSync } from "node:fs";

const text = readFileSync(new URL("../docs/submission/SUBMISSION.md", import.meta.url), "utf8").replace(/\r\n/g, "\n");

function section(title) {
  const match = new RegExp(`^## ${title}\\n([\\s\\S]*?)(?=\\n## |(?![\\s\\S]))`, "m").exec(text);
  if (!match) throw new Error(`Missing section "## ${title}"`);
  return match[1].trim();
}

const fields = [
  { name: "Title", value: section("Project title"), min: 5, max: 50 },
  { name: "Short description", value: section("Short description"), min: 1, max: 255 },
  { name: "Long description", value: section("Long description"), min: 600, max: 2000, minWords: 100 },
];

let failed = false;
for (const field of fields) {
  const chars = [...field.value].length;
  const words = field.value.split(/\s+/).filter(Boolean).length;
  const ok = chars >= field.min && chars <= field.max && (!field.minWords || words >= field.minWords);
  failed ||= !ok;
  console.log(
    `${ok ? "ok  " : "FAIL"} ${field.name}: ${chars} chars (limit ${field.min}-${field.max}), ${words} words${
      field.minWords ? ` (min ${field.minWords})` : ""
    }`
  );
}
process.exit(failed ? 1 : 0);
