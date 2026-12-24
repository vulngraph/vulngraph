// Short clips of single screens. Each scene is a list of steps; `node clips.mjs
// <scene>` records one, `PROBE=1` saves a still after each step instead.
import { readFileSync } from 'node:fs';
import { open, record, encode, glide } from './lib.mjs';

const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const text = (t, o = {}) => p => p.getByText(t, o).first();
const role = (r, name) => p => p.getByRole(r, { name }).first();
// The drawer's section headings repeat words used in the navigation: take the last match.
const last = t => p => p.getByText(t).last();

const GITHUB_Q = `MATCH (repo:Repo)-[w:GitHubWorkflow]->(wf:Asset)
MATCH (wf)-[f:FederatedAccessAsset]->(role:IamRole)
OPTIONAL MATCH (role)-[e:CanEscalateTo]->(adm:IamRole)
OPTIONAL MATCH (wf)-[t:GitHubWorkflowToken]->(scope:Asset)
RETURN repo, w, wf, f, role, e, adm, t, scope`;

// The Disk scan panel on a VM's asset page.
const diskPanel = p => p.getByRole('region', { name: 'Disk scan' });

export const SCENES = {
  findings: ['/investigate/findings?view=all', ['hold', 2600], ['click', text('known exploited vulnerability (CISA KEV)')], ['hold', 2800], ['scroll', 420], ['hold', 2400]],
  decisions: ['/decisions', ['hold', 2200], ['click', text('Review', { exact: false })], ['hold', 3000], ['scroll', 360], ['hold', 2400]],
  posture: ['/compliance', ['hold', 1800], ['click', text('EC2 instances should not be internet-exposed')], ['hold', 2600], ['scroll', 380], ['hold', 2400]],
  drift: ['/investigate/drift', ['hold', 2200], ['scroll', 460], ['hold', 2600]],
  identity: ['/investigate/identity', ['hold', 2000], ['click', role('button', 'Fullscreen')], ['hold', 3200], ['click', role('button', 'Exit')], ['click', text('People', { exact: false })], ['hold', 2600]],
  assets: ['/investigate/assets', ['hold', 1600], ['click', role('button', /^Exposure:/)], ['hold', 600], ['click', text('Either', { exact: true })], ['hold', 1600], ['click', text('acme-web-1', { exact: true })], ['hold', 1600], ['click', last(/^findings$/i)], ['hold', 2000], ['click', last(/^blast radius$/i)], ['hold', 2800]],
  data: ['/investigate/dspm', ['hold', 2000], ['click', text('acme-customer-exports')], ['hold', 1600], ['click', last(/^findings$/i)], ['hold', 2800]],
  // Assumes the demo connector is already opted in to disk scanning (DISK_SCAN_ENABLED
  // on, mode existing snapshots) and its scan has finished: the web server reads, the batch worker is encrypted.
  diskscan: ['/settings?sub=connectors', ['hold', 1800], ['click', role('button', 'Configure disk scan')], ['hold', 3200],
    ['goto', '/investigate/assets/i-0acme00000000web1'], ['hold', 1400], ['reveal', diskPanel], ['hold', 3400],
    ['goto', '/investigate/assets/i-0acme0000000batch1'], ['hold', 1400], ['reveal', diskPanel], ['hold', 3200]],
  // Needs a cluster with delivered runtime events; the bundled demo estate has none. The panel shows three rules until
  // "Show all" is clicked: the scene opens one card's Details first, then expands the list, scrolls through it and ends
  // on the Blast radius panel, which for a workload shows what its pods reach. RUNTIME_ASSET is the workload's asset id.
  runtime: [`/investigate/assets/${encodeURIComponent(process.env.RUNTIME_ASSET ?? 'shop-prod/deployment/shop/payments-api')}`, ['hold', 2600],
    ['scroll', 640], ['hold', 2000],
    ['click', role('button', /^Details for/)], ['hold', 2400],
    ['click', role('button', /^Show all \d+$/)], ['hold', 1200], ['scroll', 520], ['hold', 2400], ['scroll', 420], ['hold', 1400],
    ['reveal', p => p.locator('#blast-radius'), 'start'], ['hold', 3600]],
  github: ['/investigate/graph', ['hold', 800], ['cypher', GITHUB_Q], ['hold', 1200], ['click', role('button', 'Fullscreen')], ['hold', 3800]],
};

async function step(page, s, rec) {
  const [kind, arg] = s;
  if (kind === 'hold') return page.waitForTimeout(arg);
  if (kind === 'goto') {
    // A full page load stalls the screenshot loop, so move within the single-page app.
    await page.evaluate(path => { history.pushState({}, '', path); dispatchEvent(new PopStateEvent('popstate')); }, arg);
    await page.waitForLoadState('networkidle');
    return page.waitForTimeout(800);
  }
  if (kind === 'scroll') { await page.evaluate(y => window.scrollBy({ top: y, behavior: 'smooth' }), arg); return page.waitForTimeout(900); }
  if (kind === 'reveal') {
    const target = arg(page);
    await target.waitFor({ timeout: 6000 });
    await target.evaluate((el, block) => el.scrollIntoView({ block, behavior: 'smooth' }), s[2] ?? 'center');
    return page.waitForTimeout(1200);
  }
  if (kind === 'cypher') {
    const ed = page.locator('textarea').first();
    await glide(page, ed); await ed.fill(''); await ed.pressSequentially(arg, { delay: 3 });
    const run = page.getByRole('button', { name: 'Run query' });
    await glide(page, run); await run.click();
    return page.waitForTimeout(1500);
  }
  const target = arg(page);
  await target.waitFor({ timeout: 6000 });
  await target.evaluate(el => el.scrollIntoView({ block: 'nearest' }));
  await glide(page, target);
  // Measured before the click: the control may be gone afterwards.
  const b = await target.boundingBox();
  await target.click();
  // Move off the control so the pointer does not cover what was clicked.
  if (b) await page.mouse.move(Math.min(b.x + b.width + 40, 1240), b.y + b.height + 34, { steps: 8 });
  await page.waitForTimeout(500);
}

const name = process.argv[2];
const [path, ...steps] = SCENES[name];
const { browser, page } = await open({ base, cookie });
await page.goto(base + path, { waitUntil: 'networkidle' });
await page.waitForTimeout(1200);
if (process.env.PROBE) {
  for (let i = 0; i < steps.length; i++) {
    try { await step(page, steps[i]); } catch (e) { console.log(name, 'step', i, steps[i][0], 'FAILED', e.message.split('\n')[0]); }
    if (steps[i][0] !== 'hold') continue;
    await page.screenshot({ path: `probe-${name}-${i}.jpg`, type: 'jpeg', quality: 70 });
  }
  console.log(name, 'probed', page.url().replace(base, ''));
} else {
  const frames = await record(page, async rec => { for (const s of steps) await step(page, s, rec); });
  console.log(name, encode(frames, process.env.OUT ?? `${name}-dark.gif`, { fps: 10, width: 1280, tail: 1.0 }));
}
await browser.close();
