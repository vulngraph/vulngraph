// bundle-budget checks the JS a first visit to /home downloads against a
// gzip budget: the entry script, the Home route chunk, and every chunk either
// imports statically (dynamic import() chunks load later and do not count).
// Run after `bun run build`; exits 1 when over budget.
import { readFileSync, readdirSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join } from "node:path";

// Gzip KB. Raise it only with a reason in the commit message.
const BUDGET_KB = 200;
// The route a first visit lands on ("/" redirects to /home).
const FIRST_ROUTE_CHUNK = /^Home-[\w-]+\.js$/;

const dist = new URL("../../web/dist/", import.meta.url).pathname;
const assets = join(dist, "assets");

const html = readFileSync(join(dist, "index.html"), "utf8");
const entry = html.match(/<script[^>]+src="\/assets\/([^"]+\.js)"/)?.[1];
if (!entry) throw new Error("bundle-budget: no entry script in web/dist/index.html");
const route = readdirSync(assets).find((f) => FIRST_ROUTE_CHUNK.test(f));
if (!route) throw new Error("bundle-budget: no Home route chunk; is Home still a lazy route?");

// Static imports only: `import … from "./x.js"` and `import "./x.js"`, never
// `import("./x.js")`.
const STATIC_IMPORT = /(?:^|[;\s}])import\s*(?:[\w$*{}\s,]+from\s*)?["']\.\/([^"']+\.js)["']/g;

const seen = new Set();
function walk(file) {
  if (seen.has(file)) return;
  seen.add(file);
  const src = readFileSync(join(assets, file), "utf8");
  for (const m of src.matchAll(STATIC_IMPORT)) walk(m[1]);
}
walk(entry);
walk(route);

const rows = [...seen].map((f) => {
  const raw = readFileSync(join(assets, f));
  return { file: f, raw: raw.length / 1024, gzip: gzipSync(raw).length / 1024 };
});
rows.sort((a, b) => b.gzip - a.gzip);
const total = rows.reduce((n, r) => n + r.gzip, 0);
const rawTotal = rows.reduce((n, r) => n + r.raw, 0);

for (const r of rows) console.log(`${r.gzip.toFixed(1).padStart(8)} KB gzip  ${r.raw.toFixed(1).padStart(8)} KB  ${r.file}`);
console.log(`first-route JS: ${total.toFixed(1)} KB gzip (${rawTotal.toFixed(1)} KB raw), budget ${BUDGET_KB} KB gzip`);
if (total > BUDGET_KB) {
  console.error(`bundle-budget: first-route JS is ${(total - BUDGET_KB).toFixed(1)} KB over budget`);
  process.exit(1);
}
