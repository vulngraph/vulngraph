// Stills of single screens on the bundled demo estate, at a 1280 px layout and 2x pixels, for
// docs/images and website/assets. `node stills.mjs [name...]` saves each named still (all of them
// when none is named) as OUT_DIR/<name>.png. A still is a page, the steps of a clips.mjs scene, and
// the layout height to capture (`full` for the whole page). It changes no state.
import { readFileSync, mkdirSync } from 'node:fs';
import { open, step } from './lib.mjs';

const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const outDir = process.env.OUT_DIR ?? '.';
const text = (t, o = {}) => p => p.getByText(t, o).first();
const role = (r, name) => p => p.getByRole(r, { name }).first();
// The demo's container images are named after their ECR repository.
const image = i => p => p.getByText(/^demo-acme\.dkr/).nth(i);

const EXTERNAL_Q = `MATCH (a:Asset)-[x:ExposedToInternet]->(i:Asset {id: 'internet'})
WHERE a.region = 'us-east-1' AND a.provider = 'aws'
RETURN a, x, i`;
const RUNS_Q = `MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img:Asset)
RETURN w, ri, img`;
const SUPPLY_Q = `MATCH (repo:Repo)-[d:DeploysToService]->(w:Asset)-[x:ExposedToInternet]->(i:Asset {id: 'internet'})
MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img:Asset)
RETURN repo, d, w, x, i, ri, img`;
// Fullscreen, then expand the images; a double-click also opens the node's panel, which ✕ closes, and f fits the view.
const graph = (q, expand = [], close = false) => ['/investigate/graph', ['cypher', q], ['hold', 2500], ['click', role('button', 'Fullscreen')], ['hold', 2000],
  ...expand.flatMap(i => [['dblclick', image(i)], ['hold', 2500]]), ...(close ? [['click', role('button', '✕')]] : []),
  ...(expand.length ? [['press', 'f'], ['hold', 1500]] : [])];
// The escalation finding's page, opened from its row.
const escalation = ['/investigate/findings?view=all&grouped=false&checks=aws-privesc-11', ['hold', 1500],
  ['click', text(/PassRole/)], ['hold', 1200], ['click', text('Full detail')], ['hold', 2500]];

export const STILLS = {
  'overview-dark': [745, '/home', ['hold', 1500]],
  'home-changes-dark': ['full', '/home', ['hold', 1500]],
  'must-fix-dark': [400, '/investigate/findings?view=urgent', ['hold', 1500]],
  'escalation-dark': [330, '/investigate/findings?view=all&checks=aws-privesc-11', ['hold', 1500]],
  'finding-detail-dark': [1000, ...escalation],
  'asset-detail-dark': ['full', '/investigate/assets/i-0acme00000000web1', ['hold', 2500]],
  'assets-internet-facing-dark': [760, '/investigate/assets?exposure=any', ['hold', 1500]],
  'compliance-dark': [760, '/compliance', ['hold', 1500]],
  'data-security-dark': [655, '/investigate/dspm', ['hold', 1500]],
  'drift-dark': [640, '/investigate/drift', ['hold', 1500]],
  'identity-dark': [760, '/investigate/identity', ['hold', 2000]],
  'external-us-east-1-dark': [800, ...graph(EXTERNAL_Q)],
  'litellm-where-running-dark': [800, ...graph(RUNS_Q, [0, 1])],
  'supply-chain-dark': [800, ...graph(SUPPLY_Q, [0], true)],
};

const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(STILLS);
mkdirSync(outDir, { recursive: true });
let failed = 0;
for (const name of names) {
  const [height, path, ...steps] = STILLS[name];
  const { browser, page } = await open({ base, cookie, height: height === 'full' ? 800 : height });
  try {
    await page.goto(base + path, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1200);
    for (const s of steps) await step(page, s);
    // The pointer, and on a whole-page still the floating assistant button, which would land mid-page.
    await page.evaluate(full => {
      document.getElementById('__cursor')?.remove();
      if (full) document.querySelector('[aria-label="Open AI assistant"]')?.style.setProperty('visibility', 'hidden');
    }, height === 'full');
    await page.mouse.move(0, 0);
    await page.screenshot({ path: `${outDir}/${name}.png`, fullPage: height === 'full' });
    console.log(name, 'saved');
  } catch (e) {
    failed++;
    console.log(name, 'FAILED', e.message.split('\n')[0]);
  } finally {
    await browser.close();
  }
}
process.exitCode = failed ? 1 : 0;
